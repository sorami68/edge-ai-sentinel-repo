"""ROS 2 AMR node: AMRCore behind ROS 2 topics/services; optionally drives a Gazebo TurtleBot3.

Topics (namespace = robot name, e.g. /AMR_2):
  sub  cmd          std_msgs/String   signed JSON command (fleet manager bridge)
  pub  telemetry    std_msgs/String   JSON sample at 10 Hz (features for the robot model)
  pub  cmd_vel      geometry_msgs/Twist   (use_gazebo:=true -> drives the simulated robot)
  sub  odom         nav_msgs/Odometry     (use_gazebo:=true -> pose from the simulator)
  srv  safe_stop    std_srvs/Trigger  local safety service called by the fleet bridge

With SROS2 in Enforce mode only enclaves granted /AMR_2/cmd may publish there, so a rogue relay
cannot even join. The drill disables SROS2 + sets permissive:=true to reproduce the demo attack.
"""
from __future__ import annotations

import json
import math
import os
import sys
import time
from pathlib import Path

import rclpy
from geometry_msgs.msg import Twist
from nav_msgs.msg import Odometry
from rclpy.node import Node
from std_msgs.msg import String
from std_srvs.srv import Trigger

ADDON = os.environ.get("SENTINEL_ADDON", str(Path(__file__).resolve().parents[5]))
sys.path.insert(0, ADDON)
from apps.amr.core import AMRCore  # noqa: E402


class AmrNode(Node):
    def __init__(self) -> None:
        super().__init__("amr_node")
        self.declare_parameter("robot", "AMR-2")
        self.declare_parameter("key_file", "/etc/sentinel/cell.key")
        self.declare_parameter("permissive", False)
        self.declare_parameter("use_gazebo", False)
        self.declare_parameter("fleet_ids", ["fleet-manager"])
        name = self.get_parameter("robot").value
        key = bytes.fromhex(Path(self.get_parameter("key_file").value).read_text().strip())
        self.gz = bool(self.get_parameter("use_gazebo").value)
        self.core = AMRCore(name, key, fleet_ips=tuple(self.get_parameter("fleet_ids").value),
                            permissive=bool(self.get_parameter("permissive").value))
        self.pub_tel = self.create_publisher(String, "telemetry", 10)
        self.pub_vel = self.create_publisher(Twist, "cmd_vel", 10)
        self.create_subscription(String, "cmd", self.on_cmd, 50)
        if self.gz:
            self.create_subscription(Odometry, "odom", self.on_odom, 20)
        self.create_service(Trigger, "safe_stop", self.on_safe_stop)
        self.create_timer(0.1, self.tick)
        self.get_logger().info(f"{name}: gazebo={self.gz} permissive={self.core.permissive}")

    def on_cmd(self, msg: String) -> None:
        try:
            cmd = json.loads(msg.data)
        except ValueError:
            self.core.cnt["cmds"] += 1
            self.core.cnt["unsigned"] += 1
            return
        self.core.receive(cmd, str(cmd.get("src", "unknown")))

    def on_odom(self, msg: Odometry) -> None:
        p, q = msg.pose.pose.position, msg.pose.pose.orientation
        self.core.x, self.core.y = p.x, p.y
        self.core.th = math.atan2(2 * (q.w * q.z + q.x * q.y), 1 - 2 * (q.y * q.y + q.z * q.z))

    def on_safe_stop(self, req, resp):
        self.core.mode = "SAFE_STOP"
        resp.success, resp.message = True, "SAFE_STOP"
        return resp

    def tick(self) -> None:
        if self.gz:      # the simulator integrates motion; keep core pose from odom
            x, y, th = self.core.x, self.core.y, self.core.th
            s = self.core.step(0.1)
            self.core.x, self.core.y, self.core.th = x, y, th
        else:
            s = self.core.step(0.1)
        tw = Twist()
        tw.linear.x, tw.angular.z = float(self.core.v), float(self.core.w)
        self.pub_vel.publish(tw)
        s["robot"] = self.core.name
        s["ts"] = time.time()
        self.pub_tel.publish(String(data=json.dumps(s)))


def main() -> None:
    rclpy.init()
    n = AmrNode()
    try:
        rclpy.spin(n)
    finally:
        n.destroy_node()
        rclpy.shutdown()
