"""Robot cell: three AMR nodes (internal kinematics) + fleet bridge.

  ros2 launch sentinel_amr amr_cell.launch.py key_file:=/etc/sentinel/cell.key permissive:=false
"""
from launch import LaunchDescription
from launch.actions import DeclareLaunchArgument
from launch.substitutions import LaunchConfiguration
from launch_ros.actions import Node


def generate_launch_description():
    key = LaunchConfiguration("key_file")
    perm = LaunchConfiguration("permissive")
    robots = ["AMR_1", "AMR_2", "AGV_3"]
    nodes = [Node(package="sentinel_amr", executable="amr_node", namespace=r, name="amr_node",
                  parameters=[{"robot": r.replace("_", "-"), "key_file": key, "permissive": perm}])
             for r in robots]
    nodes.append(Node(package="sentinel_amr", executable="fleet_bridge", name="fleet_bridge",
                      parameters=[{"robots": robots, "key_file": key, "http_port": 8088}]))
    return LaunchDescription([
        DeclareLaunchArgument("key_file", default_value="/etc/sentinel/cell.key"),
        DeclareLaunchArgument("permissive", default_value="false"),
        *nodes,
    ])
