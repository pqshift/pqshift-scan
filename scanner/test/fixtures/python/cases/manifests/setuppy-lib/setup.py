from setuptools import find_packages, setup

setup(
    name="vault-client",
    version="1.2.0",
    packages=find_packages(),
    python_requires=">=3.10",
    install_requires=[
        "requests>=2.31",
        "cryptography>=45.0.1",
        "paramiko>=5.1.0",
    ],
)
