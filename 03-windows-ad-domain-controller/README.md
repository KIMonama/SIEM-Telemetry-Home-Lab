
# Module 3: Windows Server Provisioning & Active Directory Domain Controller Setup

## 1. Executive Summary & Objective

The objective of Module 3 is to provision a Windows Server virtual machine, configure core network and identity parameters, install Active Directory Domain Services (AD DS), and promote the server to an Active Directory Domain Controller (DC). Establishing a domain controller creates a simulated corporate identity network capable of generating enterprise-grade authentication, session, and administrative logs for subsequent SIEM ingestion.

## 2. Infrastructure Specifications & Configuration

| Parameter | Specification / Setting |
| :--- | :--- |
| Operating System | Windows Server 2022 Standard / Evaluation |
| Hypervisor | Oracle VirtualBox (Bridged Network Adapter) |
| Static IP Address | `192.168.168.50` |
| Subnet Mask & Gateway | `255.255.255.0` \| Gateway: `192.168.168.1` |
| Local DNS Resolver | `127.0.0.1` (Self-Referencing Loopback) |
| Hostname | `WIN-DC01` |
| Active Directory Forest | `soc.lab` (Local Lab Root Domain) |

## 3. Step-by-Step Implementation & Configuration

### 3.1 Hostname and Static IP Configuration

To ensure stable network routing and local name resolution, the Windows Server was assigned a static IPv4 address within the lab subnet (`192.168.168.50`), a default gateway matching the network repeater (`192.168.168.1`), and a self-referencing DNS pointer (`127.0.0.1`) to support upcoming directory services. The system hostname was updated to `WIN-DC01`.

<img src="images/image1.png" alt="Network adapter properties showing the static IPv4 configuration" width="750" />

> *Network adapter properties showing the static IPv4 configuration, subnet mask, gateway, and local loopback DNS assignment.*

### 3.2 Active Directory Domain Services (AD DS) Promotion

The Active Directory Domain Services role was installed via Windows Server Manager. Following package deployment, the server was promoted to a Domain Controller by establishing a new forest root domain (`soc.lab`), configuring Directory Services Restore Mode (DSRM) credentials, and integrating local DNS services.

- **Root Domain:** `soc.lab`
- **NetBIOS Domain Name:** `SOC`

<img src="images/image2.png" alt="Active Directory Domain Controller promotion wizard showing successful forest creation and prerequisite validation for `soc.lab`" width="750" />

> *Active Directory Domain Controller promotion wizard showing successful forest creation and prerequisite validation for `soc.lab`.*

### 3.3 Domain Controller Prerequisites & Promotion

Following directory options and DSRM password configuration, the prerequisite validation checks were executed to confirm the system's readiness to host domain services prior to final installation and system reboot.

<img src="images/image3.png" alt="Prerequisites Check screen confirming successful validation prior to domain promotion" width="750" />

> *Prerequisites Check screen confirming successful validation prior to domain promotion.*

### 3.4 Identity Management & Verification

Following promotion and system reboot, the environment was verified using administrative management tools. A dedicated Organizational Unit (`LabUsers`) and an initial test account were provisioned to prepare for upcoming Windows Security event generation and telemetry auditing.

<img src="images/image4.png" alt="Active Directory Users and Computers (ADUC) management console displaying the configured domain structure (`soc.lab`), the `LabUsers` OU, and test user objects." width="750" />

> *Active Directory Users and Computers (ADUC) management console displaying the configured domain structure (`soc.lab`), the `LabUsers` OU, and test user objects.*

## 4. Conclusion & Next Steps

Module 3 successfully establishes the enterprise identity core of the lab. With Active Directory operational on the Windows Server VM, the environment is fully prepared for **Module 4: Endpoint Telemetry (Sysmon) & Universal Forwarder Log Ingestion**.
