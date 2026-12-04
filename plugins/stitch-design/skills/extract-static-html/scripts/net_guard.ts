/**
 * Guards for fetching remote images named by untrusted HTML.
 *
 * Checking the hostname text is not enough: "internal.example.com" can
 * resolve to 127.0.0.1 or 169.254.169.254, and a DNS answer can change
 * between a check and the connection. So the address is resolved once,
 * every answer is checked, and the request is pinned to a checked address.
 */
import dns from 'node:dns';
import net from 'node:net';

const blocked = new net.BlockList();
for (const [prefix, bits] of [
  ['0.0.0.0', 8],        // "this" network
  ['10.0.0.0', 8],       // private
  ['100.64.0.0', 10],    // carrier-grade NAT
  ['127.0.0.0', 8],      // loopback
  ['169.254.0.0', 16],   // link-local, cloud metadata
  ['172.16.0.0', 12],    // private
  ['192.0.0.0', 24],     // IETF protocol assignments
  ['192.168.0.0', 16],   // private
  ['198.18.0.0', 15],    // benchmarking
  ['224.0.0.0', 4],      // multicast
  ['240.0.0.0', 4],      // reserved, broadcast
] as const) blocked.addSubnet(prefix, bits, 'ipv4');
for (const [prefix, bits] of [
  // Ranges that carry an IPv4 address inside an IPv6 one. A gateway or the
  // host's own stack can turn these into a connection to a private IPv4
  // address, and none of them is needed to fetch a public image, so the
  // whole range is refused instead of decoding the embedded address.
  ['::', 96],            // IPv4-compatible (deprecated), e.g. ::127.0.0.1
  ['64:ff9b::', 96],     // NAT64 well-known prefix
  ['64:ff9b:1::', 48],   // NAT64 local-use prefix
  ['2001::', 32],        // Teredo
  ['2002::', 16],        // 6to4
  ['2001:db8::', 32],    // documentation
  ['fec0::', 10],        // site-local (deprecated)
  ['fc00::', 7],         // unique local
  ['fe80::', 10],        // link-local
  ['ff00::', 8],         // multicast
] as const) blocked.addSubnet(prefix, bits, 'ipv6');

/** True for an IP address on the public internet. IPv4-mapped IPv6 is checked as IPv4. */
export function isPublicAddress(address: string): boolean {
  const family = net.isIP(address);
  if (family === 0) return false;
  return !blocked.check(address, family === 6 ? 'ipv6' : 'ipv4');
}

/** The host of a URL without the brackets Node puts around IPv6 literals. */
export function urlHost(parsed: URL): string {
  return parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
}

type Resolver = (hostname: string) => Promise<Array<{ address: string; family: number }>>;

const systemResolver: Resolver = (hostname) => dns.promises.lookup(hostname, { all: true });

/**
 * Resolves the URL's host and returns one public address to connect to.
 * Throws when the protocol is not http(s), when the host does not resolve, or
 * when ANY of its addresses is not public (a mixed answer is treated as hostile).
 */
export async function resolvePublicAddress(
  parsed: URL,
  resolver: Resolver = systemResolver,
): Promise<{ address: string; family: number }> {
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`protocol not allowed: ${parsed.protocol}`);
  }
  const host = urlHost(parsed);
  const literal = net.isIP(host);
  const answers = literal ? [{ address: host, family: literal }] : await resolver(host);
  if (answers.length === 0) throw new Error('host did not resolve');
  for (const a of answers) {
    if (!isPublicAddress(a.address)) throw new Error('host resolves to a non-public address');
  }
  return answers[0];
}

/**
 * A `lookup` option for http(s).get that always answers with the address that
 * was already checked, so a second DNS answer cannot redirect the connection.
 */
export function pinnedLookup(pinned: { address: string; family: number }) {
  return (_hostname: string, options: any, callback: any): void => {
    const cb = typeof options === 'function' ? options : callback;
    if (options && typeof options === 'object' && options.all) {
      cb(null, [{ address: pinned.address, family: pinned.family }]);
    } else {
      cb(null, pinned.address, pinned.family);
    }
  };
}

/**
 * The MIME type to put in a data: URI for a fetched image. A server controls
 * its Content-Type header, so anything that is not a plain image type falls
 * back to a fixed one; this keeps quotes, markup and parameters out of the URI.
 */
export function safeImageMime(contentType: unknown): string {
  const first = Array.isArray(contentType) ? contentType[0] : contentType;
  const mime = String(first ?? '').split(';', 1)[0].trim().toLowerCase();
  return /^image\/[a-z0-9.+-]+$/.test(mime) ? mime : 'image/jpeg';
}
