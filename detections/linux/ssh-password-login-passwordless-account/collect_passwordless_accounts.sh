#!/bin/sh
# Print local accounts whose /etc/shadow password field is exactly "*", in Wazuh CDB list format.
# Run as root on each SSH-reachable host and merge the output into
# /var/ossec/etc/lists/detectionfoundry/passwordless-accounts on the Wazuh manager.
set -eu
awk -F: '$2 == "*" { print $1 ":" }' /etc/shadow | sort -u
