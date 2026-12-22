"""AMR-2 as a Gazebo (gz sim Harmonic) TurtleBot3 on ROS 2 Jazzy, driven by the Sentinel AMR node.

  sudo apt install ros-jazzy-turtlebot3-gazebo   # or build turtlebot3_simulations (jazzy branch)
  export TURTLEBOT3_MODEL=burger
  ros2 launch sentinel_amr gazebo_amr.launch.py key_file:=/etc/sentinel/cell.key
The node publishes /cmd_vel from its path follower and reads /odom from the simulator, so the
rogue-relay drill moves a physically simulated robot and its safety function stops it.
"""
import os

from ament_index_python.packages import get_package_share_directory
from launch import LaunchDescription
from launch.actions import DeclareLaunchArgument, IncludeLaunchDescription
from launch.launch_description_sources import PythonLaunchDescriptionSource
from launch.substitutions import LaunchConfiguration
from launch_ros.actions import Node


def generate_launch_description():
    tb3 = get_package_share_directory("turtlebot3_gazebo")
    world = IncludeLaunchDescription(PythonLaunchDescriptionSource(os.path.join(tb3, "launch", "empty_world.launch.py")))
    key = LaunchConfiguration("key_file")
    amr = Node(package="sentinel_amr", executable="amr_node", namespace="AMR_2", name="amr_node",
               parameters=[{"robot": "AMR-2", "key_file": key, "use_gazebo": True,
                            "permissive": LaunchConfiguration("permissive")}],
               remappings=[("/AMR_2/cmd_vel", "/cmd_vel"), ("/AMR_2/odom", "/odom")])
    bridge = Node(package="sentinel_amr", executable="fleet_bridge", name="fleet_bridge",
                  parameters=[{"robots": ["AMR_2"], "key_file": key, "http_port": 8088}])
    return LaunchDescription([DeclareLaunchArgument("key_file", default_value="/etc/sentinel/cell.key"),
                              DeclareLaunchArgument("permissive", default_value="false"),
                              world, amr, bridge])
