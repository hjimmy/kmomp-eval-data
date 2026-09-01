# Updateinfo

One XML per Product and architecture. E3 and E4 are separate experiments. Each reads the file for the host architecture. E3 compares the returned RPM set with the advisory in that file. E4’s On arm requests the NEVRAs written in the host Product file. E4’s Off arm searches package names across the files loaded for that run and stamps the host architecture on the chosen build.

| Corpus | Arch | File |
| --- | --- | --- |
| C1 Kylin Server V10 SP3 2403 | x86_64 | `x86_64/kylin-server-v10-sp3-2403.xml` |
| C2 Kylin Server V10 SP3 2403 | aarch64 | `aarch64/kylin-server-v10-sp3-2403.xml` |
| C3 RHEL 8.4 | x86_64 | `x86_64/rhel-8.4.xml` |
| C4 RHEL | aarch64 | `aarch64/rhel.xml` |
| C5 AlmaLinux 8.10 | x86_64 | `x86_64/almalinux-8.10.xml` |
| C6 AlmaLinux 8.10 | aarch64 | `aarch64/almalinux-8.10.xml` |
| C7 Rocky Linux 9 (Rocket) | x86_64 | `x86_64/rocky-9.xml` |
| C8 Rocky Linux 9 (Rocket) | aarch64 | `aarch64/rocky-9.xml` |

The Kylin aarch64 file is the original updateinfo used for the current E4 count. Scripts load only the files in this table. XML files placed directly in `data/updateinfo/` are not part of the scored set. CentOS 8 is not listed: those trees do not ship updateinfo.
