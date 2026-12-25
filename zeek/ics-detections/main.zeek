##! ics-detections: Zeek detections for Modbus/TCP, DNP3 and Siemens S7comm.
##!
##! Each detection raises a Notice (written to notice.log). The notice message starts with the
##! same ICSD id as the matching Suricata rule. detections.json explains each one in plain words.
##!
##! Tell the script about your site in local.zeek, for example:
##!
##!   redef ICSDetections::ot_devices += { 192.168.10.0/24 };
##!   redef ICSDetections::ics_clients += { 192.168.20.0/24 };
##!   redef ICSDetections::modbus_writers += { 192.168.20.11, 192.168.20.50 };
##!   redef ICSDetections::dnp3_masters += { 192.168.20.11 };
##!   redef ICSDetections::eng_stations += { 192.168.20.50 };
##!
##! Tested with Zeek 7.0. Uses Zeek's built-in Modbus and DNP3 analyzers. Zeek has no built-in
##! S7comm analyzer, so the S7 checks read bytes at fixed positions in each TCP segment, like the
##! Suricata rules. For production S7 monitoring, CISA's ICSNPP-S7comm plugin parses the protocol fully.

@load base/frameworks/notice
@load base/protocols/modbus
@load base/protocols/dnp3

module ICSDetections;

export {
	redef enum Notice::Type += {
		## ICSD-001
		Modbus_Unauthorized_Write,
		## ICSD-002
		Modbus_Listen_Only_Mode,
		## ICSD-003
		Modbus_Device_ID_Read,
		## ICSD-004
		DNP3_Restart,
		## ICSD-005
		DNP3_Unauthorized_Operate,
		## ICSD-006
		DNP3_Unsolicited_Disabled,
		## ICSD-007
		S7_PLC_Stop,
		## ICSD-008
		S7_Program_Download,
		## ICSD-009
		S7_Program_Upload,
		## ICSD-010
		ICS_Unexpected_Client,
	};

	## PLCs, RTUs and remote I/O. If left empty, every server counts as an OT device.
	const ot_devices: set[subnet] = {} &redef;
	## Networks allowed to talk Modbus, DNP3 or S7 to OT devices.
	const ics_clients: set[subnet] = {} &redef;
	## Hosts allowed to write over Modbus (HMIs, engineering workstation).
	const modbus_writers: set[addr] = {} &redef;
	## Hosts allowed to send DNP3 control commands (the SCADA master).
	const dnp3_masters: set[addr] = {} &redef;
	## Engineering workstations.
	const eng_stations: set[addr] = {} &redef;
}

# Modbus function codes that change something on the device.
const modbus_write_codes: set[count] = { 5, 6, 15, 16, 22, 23 };
# DNP3 control function codes: select, operate, direct operate, direct operate no ack.
const dnp3_operate_codes: set[count] = { 3, 4, 5, 6 };
const ics_ports: set[port] = { 102/tcp, 502/tcp, 20000/tcp };

function in_nets(a: addr, nets: set[subnet]): bool
	{
	for ( n in nets )
		if ( a in n )
			return T;
	return F;
	}

function is_ot(a: addr): bool
	{
	return |ot_devices| == 0 || in_nets(a, ot_devices);
	}

function alert(c: connection, t: Notice::Type, id: string, what: string, attack: string)
	{
	NOTICE([$note=t, $conn=c,
	        $msg=fmt("%s %s", id, what),
	        $sub=fmt("ATT&CK for ICS %s", attack),
	        $identifier=cat(c$id$orig_h, c$id$resp_h)]);
	}

# ------------------------------------------------------------------------------------- Modbus/TCP

event modbus_message(c: connection, headers: ModbusHeaders, is_orig: bool)
	{
	if ( ! is_orig || ! is_ot(c$id$resp_h) )
		return;

	# ICSD-001
	if ( headers$function_code in modbus_write_codes && c$id$orig_h !in modbus_writers )
		alert(c, Modbus_Unauthorized_Write, "ICSD-001",
		      fmt("Modbus write (function %d) from a host not in modbus_writers", headers$function_code),
		      "T0836, T1692.001");

	# ICSD-003
	if ( headers$function_code == 43 && c$id$orig_h !in eng_stations )
		alert(c, Modbus_Device_ID_Read, "ICSD-003",
		      "Modbus device identification read from a non-engineering host", "T0888");
	}

event modbus_diagnostics_request(c: connection, headers: ModbusHeaders, subfunction: count, data: string)
	{
	# ICSD-002
	if ( subfunction == 4 && is_ot(c$id$resp_h) )
		alert(c, Modbus_Listen_Only_Mode, "ICSD-002", "Modbus force listen only mode", "T0814");
	}

# ------------------------------------------------------------------------------------- DNP3

event dnp3_application_request_header(c: connection, is_orig: bool, application: count, fc: count)
	{
	if ( ! is_orig || ! is_ot(c$id$resp_h) )
		return;

	# ICSD-004
	if ( fc == 13 || fc == 14 )
		alert(c, DNP3_Restart, "ICSD-004",
		      fc == 13 ? "DNP3 cold restart" : "DNP3 warm restart", "T0816");

	# ICSD-005
	if ( fc in dnp3_operate_codes && c$id$orig_h !in dnp3_masters )
		alert(c, DNP3_Unauthorized_Operate, "ICSD-005",
		      fmt("DNP3 control command (function %d) from a host not in dnp3_masters", fc), "T1692.001");

	# ICSD-006
	if ( fc == 21 && c$id$orig_h !in dnp3_masters )
		alert(c, DNP3_Unsolicited_Disabled, "ICSD-006",
		      "DNP3 disable unsolicited responses from a host not in dnp3_masters", "T1691.002");
	}

# ------------------------------------------------------------------------------------- Siemens S7comm
# Byte positions in a TCP segment carrying one S7 request:
#   0-1 TPKT 03 00 | 4-6 COTP 02 f0 80 | 7 protocol id 32 | 8 ROSCTR 01 (job) | 17 function

event tcp_packet(c: connection, is_orig: bool, flags: string, seq: count, ack: count, len: count, payload: string)
	{
	if ( ! is_orig || c$id$resp_p != 102/tcp || len < 18 || ! is_ot(c$id$resp_h) )
		return;
	if ( payload[0:2] != "\x03\x00" || payload[4:9] != "\x02\xf0\x80\x32\x01" )
		return;

	local f = payload[17];
	# ICSD-007
	if ( f == "\x29" )
		alert(c, S7_PLC_Stop, "ICSD-007", "S7comm PLC stop", "T0858");
	# ICSD-008
	else if ( f == "\x1a" )
		alert(c, S7_Program_Download, "ICSD-008", "S7comm program download", "T0843");
	# ICSD-009
	else if ( f == "\x1d" )
		alert(c, S7_Program_Upload, "ICSD-009", "S7comm program upload", "T0845");
	}

# ------------------------------------------------------------------------------------- Any of the three

event connection_established(c: connection)
	{
	# ICSD-010
	if ( c$id$resp_p in ics_ports && is_ot(c$id$resp_h) && in_nets(c$id$orig_h, ics_clients) == F )
		NOTICE([$note=ICS_Unexpected_Client, $conn=c,
		        $msg=fmt("ICSD-010 Industrial protocol traffic (%s) from outside ics_clients", c$id$resp_p),
		        $sub="ATT&CK for ICS T0846",
		        $identifier=cat(c$id$orig_h),
		        $suppress_for=1hr]);
	}
