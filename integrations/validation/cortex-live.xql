// 1. Did the events arrive? You must see 01, 02, 03, 04, 07, 09, 10, 11, 12, 14, 91, 92, 93, 94, 95, and from Linux 06, 13.
config case_sensitive = false
| preset=xdr_process
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_command_line contains "SARAB-TEST" or action_process_image_path contains "SARAB-TEST"
| fields _time, agent_hostname, action_process_image_path, action_process_image_command_line

// 2. Do the rules find them? PASS: exactly 01, 02, 03, 04, 07, 09, 10, 11, 12, 14, and from Linux 06, 13. FAIL: one is missing, or a 9x is there.
config case_sensitive = false
| preset=xdr_process
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_command_line contains "SARAB-TEST" or action_process_image_path contains "SARAB-TEST"
| filter (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_command_line ~= "[A-Za-z][\x{0660}-\x{0669}\x{06F0}-\x{06F9}]+[A-Za-z0-9]|[0-9][\x{0660}-\x{0669}\x{06F0}-\x{06F9}]+[A-Za-z]")
    or (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_command_line ~= "(?i)\s--?(l|r|local|remote)?-?p(ort)?[ =:]?[\x22']?[\x{0660}-\x{0669}\x{06F0}-\x{06F9}]{2,5}([\x22'\s]|$)")
    or (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_command_line ~= "[A-Za-z0-9][\x{0640}\x{064B}-\x{065F}\x{0670}]+[A-Za-z0-9]")
    or (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_path ~= "[\x{3164}\x{2800}\x{FFA0}\x{115F}\x{1160}]{2,}\.[A-Za-z0-9]+$")
    or (agent_os_type = ENUM.AGENT_OS_LINUX and action_process_image_command_line ~= "[\x{061C}\x{200E}\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}][^/\s]*\.(sh|py|pl|elf|run|bin)(\s|$)")
    or (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_path ~= "[\x{061C}\x{200E}\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}][^\\]*$")
    or (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_command_line ~= "[A-Za-z0-9][\x{00AD}\x{200B}-\x{200D}\x{2060}\x{FEFF}]+[A-Za-z0-9./\\_:@=+-]|(^|[ ./\\_:@=+(\x22-])[\x{00AD}\x{200B}-\x{200D}\x{2060}\x{FEFF}]+[A-Za-z0-9]")
    or (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_command_line ~= "(?i)(powershell|pwsh).*\s[\x{2013}-\x{2015}][A-Za-z]")
    or (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_command_line ~= "[A-Za-z][\x{0391}\x{0392}\x{0395}\x{0396}\x{0397}\x{0399}\x{039A}\x{039C}\x{039D}\x{039F}\x{03A1}\x{03A4}\x{03A5}\x{03A7}\x{03BF}\x{0405}\x{0406}\x{0408}\x{0410}\x{0412}\x{0415}\x{041A}\x{041C}\x{041D}\x{041E}\x{0420}\x{0421}\x{0422}\x{0425}\x{0430}\x{0435}\x{043E}\x{0440}\x{0441}\x{0443}\x{0445}\x{0455}\x{0456}\x{0458}\x{04BB}\x{04CF}\x{0501}\x{051B}\x{051D}]|[\x{0391}\x{0392}\x{0395}\x{0396}\x{0397}\x{0399}\x{039A}\x{039C}\x{039D}\x{039F}\x{03A1}\x{03A4}\x{03A5}\x{03A7}\x{03BF}\x{0405}\x{0406}\x{0408}\x{0410}\x{0412}\x{0415}\x{041A}\x{041C}\x{041D}\x{041E}\x{0420}\x{0421}\x{0422}\x{0425}\x{0430}\x{0435}\x{043E}\x{0440}\x{0441}\x{0443}\x{0445}\x{0455}\x{0456}\x{0458}\x{04BB}\x{04CF}\x{0501}\x{051B}\x{051D}][A-Za-z]")
    or (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_command_line ~= "[rR][oO][bB][oO][cC][oO][pP][yY](\.[eE][xX][eE])?\x22?\s+(\x22[^\x22A-Za-z\x{0590}-\x{08FF}\x{FB1D}-\x{FDFF}\x{FE70}-\x{FEFC}]*[\x{0590}-\x{08FF}\x{FB1D}-\x{FDFF}\x{FE70}-\x{FEFC}][^\x22A-Za-z]*\x22|[^\s\x22A-Za-z\x{0590}-\x{08FF}\x{FB1D}-\x{FDFF}\x{FE70}-\x{FEFC}]*[\x{0590}-\x{08FF}\x{FB1D}-\x{FDFF}\x{FE70}-\x{FEFC}][^\s\x22A-Za-z]*)\s+\x22?[^\s\x22A-Za-z\x{0590}-\x{08FF}\x{FB1D}-\x{FDFF}\x{FE70}-\x{FEFC}]*[\x{0590}-\x{08FF}\x{FB1D}-\x{FDFF}\x{FE70}-\x{FEFC}].*\s/([mM][iI][rR]|[pP][uU][rR][gG][eE]|[mM][oO][vV][eE]?)(\s|$)")
    or (agent_os_type = ENUM.AGENT_OS_LINUX and action_process_image_command_line ~= "\x{001B}\[[0-9;]*[A-HJKSTfsu]|\x{001B}\[([0-9;]*;)?8m")
    or (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_command_line ~= "[hH][tT][tT][pP][sS]?://[^/\s]*[\x{FF01}-\x{FF5E}]")
| fields _time, agent_hostname, action_process_image_path, action_process_image_command_line
