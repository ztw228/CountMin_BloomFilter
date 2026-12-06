# [Windows host, VMware Workstation 17] create the Ubuntu 22.04 Cloud Image VM
# Usage (PowerShell):  .\00_create_vm.ps1 [-Dir "$HOME\Documents\Virtual Machines\eNetSTL_Bloom"]
# Needs: VMware Workstation (vmrun, vmware-vdiskmanager), Python 3 + pycdlib (pip install pycdlib),
#        an SSH key in ~/.ssh/id_ed25519.pub (put into the guest by cloud-init).
param([string]$Dir = "$HOME\Documents\Virtual Machines\eNetSTL_Bloom")
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$vmw  = "C:\Program Files\VMware\VMware Workstation"
New-Item -ItemType Directory -Force $Dir | Out-Null
Set-Location $Dir
# 1. Ubuntu 22.04 cloud image (VMware streamOptimized vmdk) + checksum
curl.exe -sSL -o jammy.vmdk https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.vmdk
$sum = (curl.exe -sSL https://cloud-images.ubuntu.com/jammy/current/SHA256SUMS | Select-String "amd64.vmdk").ToString().Split(" ")[0]
if ((Get-FileHash jammy.vmdk).Hash -ne $sum.ToUpper()) { throw "SHA256 mismatch" }
# 2. convert to a Workstation disk and grow to 80 GB (cloud-init growpart enlarges /)
& "$vmw\vmware-vdiskmanager.exe" -r jammy.vmdk -t 0 disk.vmdk
& "$vmw\vmware-vdiskmanager.exe" -x 80GB disk.vmdk
Remove-Item jammy.vmdk
# 3. cloud-init NoCloud seed (user ubuntu / password ubuntu, your SSH key)
python "$here\mkseed.py" seed.iso "$HOME\.ssh\id_ed25519.pub"
# 4. VM: 8 vCPU, 12 GB, SATA disk + seed CD, vmxnet3 NAT, no nested virt / vPMC
Copy-Item "$here\eNetSTL_Bloom.vmx" .
& "$vmw\vmrun.exe" -T ws start eNetSTL_Bloom.vmx nogui
# the guest has no VMware Tools: find its IP in the NAT DHCP leases (hostname enetstl-bloom)
Write-Host "IP: see C:\ProgramData\VMware\vmnetdhcp.leases (client-hostname enetstl-bloom), then: ssh ubuntu@<ip>"