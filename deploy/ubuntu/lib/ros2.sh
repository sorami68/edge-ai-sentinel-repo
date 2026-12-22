#!/usr/bin/env bash
# ROS 2 Jazzy (Ubuntu 24.04) + Gazebo TurtleBot3 + the sentinel_amr package. Real-time kernel: see docs/DEPLOY-UBUNTU.md.
set -euo pipefail
DST=${1:-/opt/edge-sentinel}
if [[ ! -f /opt/ros/jazzy/setup.bash ]]; then
  apt-get install -y software-properties-common && add-apt-repository -y universe
  curl -sSL https://raw.githubusercontent.com/ros/rosdistro/master/ros.key -o /usr/share/keyrings/ros-archive-keyring.gpg
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/ros-archive-keyring.gpg] http://packages.ros.org/ros2/ubuntu noble main" \
    > /etc/apt/sources.list.d/ros2.list
  apt-get update -y
  apt-get install -y ros-jazzy-ros-base ros-dev-tools python3-colcon-common-extensions
  apt-get install -y ros-jazzy-turtlebot3-gazebo ros-jazzy-nav2-bringup || echo "TurtleBot3/Nav2 packages unavailable; lite AMR kinematics still work"
fi
mkdir -p /opt/sentinel_ws/src
ln -sfn "$DST/apps/amr/ros2/sentinel_amr" /opt/sentinel_ws/src/sentinel_amr
bash -c "source /opt/ros/jazzy/setup.bash && cd /opt/sentinel_ws && colcon build --symlink-install"
[[ -f /etc/sentinel/cell.key ]] || { mkdir -p /etc/sentinel; openssl rand -hex 32 > /etc/sentinel/cell.key; chmod 640 /etc/sentinel/cell.key; }
echo "[ros2] source /opt/ros/jazzy/setup.bash && source /opt/sentinel_ws/install/setup.bash && SENTINEL_ADDON=$DST ros2 launch sentinel_amr amr_cell.launch.py"
