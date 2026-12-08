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
