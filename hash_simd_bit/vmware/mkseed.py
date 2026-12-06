import io, sys, pycdlib
out, pubkey = sys.argv[1], open(sys.argv[2]).read().strip()
ud = f"""#cloud-config
hostname: enetstl-bloom
ssh_pwauth: true
users:
  - default
  - name: ubuntu
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    lock_passwd: false
    ssh_authorized_keys:
      - {pubkey}
chpasswd:
  expire: false
  list: |
    ubuntu:ubuntu
growpart: {{mode: auto, devices: ['/']}}
""".encode()
md = b"instance-id: enetstl-bloom-001\nlocal-hostname: enetstl-bloom\n"
iso = pycdlib.PyCdlib()
iso.new(interchange_level=3, joliet=3, rock_ridge='1.09', vol_ident='cidata')
for name, data in (("user-data", ud), ("meta-data", md)):
    iso.add_fp(io.BytesIO(data), len(data), '/' + name.upper().replace('-', '') + '.;1',
               rr_name=name, joliet_path='/' + name)
iso.write(out)
iso.close()
print("seed ok")
