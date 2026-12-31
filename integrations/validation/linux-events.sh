#!/bin/sh
# Makes harmless test events for Sarab's rules on a Linux test computer. "true" does nothing.
# With the address of your own web server it also asks for 3 pages that do not exist, for the web rules:
#   sh linux-events.sh http://your-test-server
set -u
/usr/bin/env true "$(printf 'SARAB-TEST-06_invoice\342\200\256fdp.sh')"
/usr/bin/env true "$(printf 'SARAB-TEST-13 \033[2K')"
if [ -n "${1:-}" ]; then
    curl -s -o /dev/null -A "$(printf 'SARAB-TEST-05')" "$1/SARAB-TEST-05?f=invoice%E2%80%AEfdp.exe"
    curl -s -o /dev/null -A "$(printf 'SARAB-TEST-08 sar\342\200\214ab')" "$1/SARAB-TEST-08"
    curl -s -o /dev/null -A "$(printf 'SARAB-TEST-96')" "$1/SARAB-TEST-96?q=%D8%AA%D9%82%D8%B1%D9%8A%D8%B1"
fi
echo "Done. Wait until your SIEM has the events."
