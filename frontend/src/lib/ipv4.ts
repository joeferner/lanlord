// IPv4 arithmetic for the address map. Addresses are plain numbers
// (0 to 2^32 - 1), not bit-twiddled, so they stay non-negative.

export function ipToInt(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    const v = Number(p);
    if (!/^\d{1,3}$/.test(p) || v > 255) return null;
    n = n * 256 + v;
  }
  return n;
}

export function intToIp(n: number): string {
  return [Math.floor(n / 16_777_216) % 256, Math.floor(n / 65_536) % 256, Math.floor(n / 256) % 256, n % 256].join(".");
}

export interface Subnet {
  /** The network address. */
  network: number;
  prefix: number;
  /** How many addresses it spans, network and broadcast included. */
  size: number;
}

/** `192.168.1.0/24`; `null` if unreadable. */
export function parseCidr(cidr: string): Subnet | null {
  const [ip, bits] = cidr.split("/");
  const n = ipToInt(ip ?? "");
  const prefix = Number(bits);
  if (n === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  const size = 2 ** (32 - prefix);
  return { network: n - (n % size), prefix, size };
}

/** Whether `n` is the network or broadcast address of `s` (a /31 or /32 has neither). */
export function isNetworkOrBroadcast(s: Subnet, n: number): boolean {
  return s.prefix < 31 && (n === s.network || n === s.network + s.size - 1);
}

export interface Range {
  start: number;
  end: number;
}

/** A range as the `dhcp_pools` setting stores it: `192.168.1.100-192.168.1.199`. */
export function parseRange(raw: string): Range | null {
  const [a, b] = raw.split("-");
  const start = ipToInt(a ?? "");
  const end = ipToInt(b ?? "");
  return start !== null && end !== null && start <= end ? { start, end } : null;
}

/** The prefix length of a dotted mask such as `255.255.252.0`; `null` if it is not a run of ones then zeros. */
export function maskToPrefix(mask: string): number | null {
  const n = ipToInt(mask);
  if (n === null) return null;
  for (let prefix = 0; prefix <= 32; prefix++) {
    if (prefixToMask(prefix) === n) return prefix;
  }
  return null;
}

/** The mask of a prefix length, as a number: 24 → 255.255.255.0. */
export function prefixToMask(prefix: number): number {
  return 2 ** 32 - 2 ** (32 - prefix);
}

/**
 * An address with its prefix or mask, as people write them: `192.168.1.10/22`, `10.0.0.0 255.255.255.0`,
 * `10.0.0.0/255.255.255.0`. A bare address is a /32. The address need not be the network address.
 */
export function parseAddressWithMask(raw: string): { ip: number; subnet: Subnet } | { error: string } {
  const text = raw.trim();
  if (!text) return { error: "Enter an address with a prefix or mask, such as 192.168.1.10/24." };
  const [addr, mask, ...rest] = text.split(/\s*\/\s*|\s+/);
  if (rest.length > 0) return { error: "Expected an address and a prefix or mask." };
  const ip = ipToInt(addr ?? "");
  if (ip === null) return { error: `${addr} is not an IPv4 address.` };
  let prefix = 32;
  if (mask !== undefined) {
    if (/^\d{1,2}$/.test(mask)) {
      prefix = Number(mask);
      if (prefix > 32) return { error: "A prefix is 0 to 32." };
    } else {
      const p = maskToPrefix(mask);
      if (p === null) return { error: `${mask} is not a subnet mask.` };
      prefix = p;
    }
  }
  const size = 2 ** (32 - prefix);
  return { ip, subnet: { network: ip - (ip % size), prefix, size } };
}
