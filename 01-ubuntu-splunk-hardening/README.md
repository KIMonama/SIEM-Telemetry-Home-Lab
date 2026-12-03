# Module 1: Ubuntu Server Infrastructure Hardening & Splunk SIEM Deployment

**Environment:** Virtualized Security Operations Center (SOC)

---

## 1. Executive Summary & Objective

The objective of Module 1 is to provision, configure, and harden a dedicated **Ubuntu Server** virtual machine to host **Splunk Enterprise** as the central Security Information and Event Management (SIEM) core for the home lab. This module documents the core server administration, network binding adjustments, system daemon management, and Logical Volume Manager (LVM) disk space expansion required to support long-term log indexing.

---

## 2. Infrastructure Specifications & Configuration

| Parameter | Specification / Setting |
| :--- | :--- |
| **Operating System** | Ubuntu Server 22.04.5 LTS |
| **Hypervisor** | Oracle VirtualBox |
| **Allocated Memory** | 5,120 MB (5 GB) |
| **CPU Allocation** | 4 Cores |
| **Storage Management** | LVM (Logical Volume Manager) |
| **Installed SIEM Engine** | Splunk Enterprise |
| **Web UI Access Port** | TCP 8000 |

---

## 3. Key Technical Challenges & Administrative Solutions

### 3.1 Logical Volume Manager (LVM) Disk Expansion

During initial setup, default Ubuntu Server installation templates constrained the root partition (`/dev/mapper/ubuntu--vg-ubuntu--lv`) to a 19 GB logical volume, leaving over 20 GB of disk space unallocated. During heavy package processing, free space dropped to 80% capacity (3.7 GB available), threatening to halt log indexing.

* **Root Cause Analysis:** LVM default volume group mapping restricted root logical volume auto-growth.
* **Remediation Commands Executed:**

```bash
sudo lvextend -l +100%FREE /dev/mapper/ubuntu--vg-ubuntu--lv
sudo resize2fs /dev/mapper/ubuntu--vg-ubuntu--lv
```

- **Before expansion:** Root partition constrained to 19 GB (`3.7 GB` available).
<img src="images/image1.png" alt="Before expansion: Root partition constrained to 19 GB (`3.7 GB` available)" width="750" />

- **After expansion:** Root filesystem expanded to `~38 GB` total capacity.
<img src="images/image2.png" alt="After expansion: Root filesystem expanded to `~38 GB` total capacity" width="750" />

> *LVM partition analysis showing the initial 19 GB restriction alongside the final expanded ~38 GB filesystem capacity.*

### 3.2 Web Interface Network Binding & Firewall Configuration

By default, Splunk Enterprise binds its web server interface strictly to local loopback (`127.0.0.1:8000`), blocking remote administrative access from host workstations across the local virtual network.

- **Remediation Action:** Updated `/opt/splunk/etc/system/local/web.conf` to configure binding across all available network interfaces (`0.0.0.0`):

```ini
[settings]
httpport = 8000
server.socket_host = 0.0.0.0
```

- **Firewall Rule Enforcement:** Allowed inbound TCP traffic on port `8000` via Uncomplicated Firewall (`ufw`):

```bash
sudo ufw allow 8000/tcp
```
<img src="images/image3.png" alt="erminal verification showing active Splunk daemon status, socket listening (`0.0.0.0:8000`), and active UFW firewall rule" width="750" />

> *Terminal verification showing active Splunk daemon status, socket listening (`0.0.0.0:8000`), and active UFW firewall rule.*

## 4. Verification & Operational Status

With storage constraints resolved, service bindings updated, and firewall rules enforced, Splunk Enterprise was configured to launch automatically on boot (`enable boot-start`). The web management console was successfully accessed from the host analyst workstation over local bridged networking at `http://<VM_IP>:8000`.

<img src="images/image4.png" alt="Live Splunk Enterprise web interface running successfully on the local network" width="750" />

> *Live Splunk Enterprise web interface running successfully on the local network.*

