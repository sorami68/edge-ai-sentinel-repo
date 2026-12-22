#!/usr/bin/env bash
# SROS2 (DDS-Security) for the robot cell: only the fleet bridge may publish /<robot>/cmd.
# Run on the robot-cell VM after `source /opt/ros/jazzy/setup.bash`.
set -euo pipefail
KS=${KEYSTORE:-/etc/sentinel/sros2_keystore}
mkdir -p "$(dirname "$KS")"
[ -d "$KS" ] || ros2 security create_keystore "$KS"
for r in AMR_1 AMR_2 AGV_3; do
  ros2 security create_enclave "$KS" "/$r/amr_node"
done
ros2 security create_enclave "$KS" /fleet_bridge
cat <<MSG
Keystore ready: $KS
Enable for every process of the cell:
  export ROS_SECURITY_KEYSTORE=$KS
  export ROS_SECURITY_ENABLE=true
  export ROS_SECURITY_STRATEGY=Enforce
Then restrict topic permissions per enclave with policy files
  (ros2 security create_permission $KS /fleet_bridge policy.xml) so that only /fleet_bridge
  may publish /AMR_*/cmd. A rogue participant without a certificate cannot join the domain.
MSG
