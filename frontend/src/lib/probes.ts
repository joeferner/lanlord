/** How the active probes are shown: name and, for Settings, what each does. Unknown probes use their own name. */
export const probeInfo: Record<string, { label: string; description: string }> = {
  dns: {
    label: "DNS",
    description:
      "Looks up each device's address in DNS (a reverse lookup through this server's resolver, usually the router or a Pi-hole) and names it after the answer, if a lookup of that name leads back to the address. Nothing is sent to the device.",
  },
  netbios: {
    label: "NetBIOS",
    description:
      "Asks devices for their NetBIOS names (UDP port 137): Windows PCs and Samba file servers answer with their computer name and workgroup.",
  },
  snmp: {
    label: "SNMP",
    description:
      "Asks devices that run SNMP (printers, NAS boxes, managed switches, some routers) for their name, model and system description. Most home devices do not answer.",
  },
  nmap: {
    label: "nmap",
    description:
      "Scans each device's 1000 most common TCP ports, names the services and versions on the open ones and guesses its operating system. Under a minute for most devices, but intrusion detection systems notice port scans.",
  },
};

export function probeLabel(name: string): string {
  return probeInfo[name]?.label ?? name;
}
