from glob import glob

from setuptools import setup

setup(
    name="sentinel_amr",
    version="0.9.1",
    packages=["sentinel_amr"],
    data_files=[
        ("share/ament_index/resource_index/packages", ["resource/sentinel_amr"]),
        ("share/sentinel_amr", ["package.xml"]),
        ("share/sentinel_amr/launch", glob("launch/*.launch.py")),
    ],
    install_requires=["setuptools"],
    zip_safe=True,
    entry_points={"console_scripts": [
        "amr_node = sentinel_amr.amr_node:main",
        "fleet_bridge = sentinel_amr.fleet_bridge:main",
    ]},
)
