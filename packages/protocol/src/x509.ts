import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  X509Certificate,
} from 'node:crypto';
import { isIPv4, isIPv6 } from 'node:net';
import { hostname } from 'node:os';

// ---------------------------------------------------------------------------
// Minimal Pure-Node ASN.1 DER Encoder & Reader (Zero external tooling/deps)
// ---------------------------------------------------------------------------

function derLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag: number, content: Buffer | readonly Buffer[]): Buffer {
  const buf = Buffer.isBuffer(content) ? content : Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), derLength(buf.length), buf]);
}

function derSeq(items: readonly Buffer[]): Buffer {
  return derTag(0x30, items);
}

function derSet(items: readonly Buffer[]): Buffer {
  return derTag(0x31, items);
}

function derCtx(num: number, item: Buffer, constructed = true): Buffer {
  return derTag((constructed ? 0xa0 : 0x80) | num, item);
}

function derIntegerFromBytes(raw: Buffer): Buffer {
  let start = 0;
  while (start < raw.length - 1 && raw[start] === 0x00) {
    start += 1;
  }
  let sliced = raw.subarray(start);
  if ((sliced[0] ?? 0) & 0x80) {
    sliced = Buffer.concat([Buffer.from([0x00]), sliced]);
  }
  return derTag(0x02, sliced);
}

function derIntegerSmall(n: number): Buffer {
  const hex = n.toString(16);
  return derIntegerFromBytes(Buffer.from(hex.length % 2 ? `0${hex}` : hex, 'hex'));
}

function derBitString(buf: Buffer, unusedBits = 0): Buffer {
  return derTag(0x03, Buffer.concat([Buffer.from([unusedBits]), buf]));
}

function derOctetString(buf: Buffer): Buffer {
  return derTag(0x04, buf);
}

function derUtf8String(str: string): Buffer {
  return derTag(0x0c, Buffer.from(str, 'utf8'));
}

function derOid(oid: string): Buffer {
  const parts = oid.split('.').map((p) => Number.parseInt(p, 10));
  const out: number[] = [parts[0]! * 40 + parts[1]!];
  for (let i = 2; i < parts.length; i += 1) {
    let v = parts[i]!;
    const enc: number[] = [v & 0x7f];
    v >>= 7;
    while (v > 0) {
      enc.unshift((v & 0x7f) | 0x80);
      v >>= 7;
    }
    out.push(...enc);
  }
  return derTag(0x06, Buffer.from(out));
}

function derAsn1Time(d: Date): Buffer {
  const pad = (x: number, w = 2) => String(x).padStart(w, '0');
  const year = d.getUTCFullYear();
  const body =
    `${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}` +
    `${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
  if (year >= 1950 && year < 2050) {
    return derTag(0x17, Buffer.from(`${pad(year % 100)}${body}`, 'ascii'));
  }
  return derTag(0x18, Buffer.from(`${pad(year, 4)}${body}`, 'ascii'));
}

interface DerElement {
  readonly tag: number;
  readonly headerLen: number;
  readonly contentLen: number;
  readonly totalLen: number;
  readonly raw: Buffer;
  readonly content: Buffer;
}

function readDerElement(buf: Buffer, offset = 0): DerElement {
  if (offset >= buf.length) {
    throw new Error('Unexpected EOF reading ASN.1 DER element.');
  }
  const tag = buf[offset]!;
  if (offset + 1 >= buf.length) {
    throw new Error('Truncated ASN.1 DER length byte.');
  }
  const lenByte = buf[offset + 1]!;
  let headerLen = 2;
  let contentLen = 0;
  if ((lenByte & 0x80) === 0) {
    contentLen = lenByte;
  } else {
    const numOctets = lenByte & 0x7f;
    if (numOctets === 0 || numOctets > 4 || offset + 2 + numOctets > buf.length) {
      throw new Error('Unsupported or truncated ASN.1 DER length.');
    }
    for (let i = 0; i < numOctets; i += 1) {
      contentLen = (contentLen << 8) | buf[offset + 2 + i]!;
    }
    headerLen = 2 + numOctets;
  }
  const totalLen = headerLen + contentLen;
  if (offset + totalLen > buf.length) {
    throw new Error('Truncated ASN.1 DER content.');
  }
  return {
    tag,
    headerLen,
    contentLen,
    totalLen,
    raw: buf.subarray(offset, offset + totalLen),
    content: buf.subarray(offset + headerLen, offset + totalLen),
  };
}

function readDerChildren(containerContent: Buffer): DerElement[] {
  const out: DerElement[] = [];
  let offset = 0;
  while (offset < containerContent.length) {
    const el = readDerElement(containerContent, offset);
    out.push(el);
    offset += el.totalLen;
  }
  return out;
}

/**
 * Extracts the exact raw ASN.1 DER `subject` Name field from an X.509 certificate
 * so CA-signed certificates carry byte-for-byte identical `issuer` DER.
 */
function extractSubjectNameDerFromCert(certPem: string): Buffer {
  const cert = new X509Certificate(certPem);
  const top = readDerElement(Buffer.from(cert.raw));
  if (top.tag !== 0x30) throw new Error('Invalid X.509 certificate SEQUENCE.');
  const topChildren = readDerChildren(top.content);
  const tbs = topChildren[0];
  if (!tbs || tbs.tag !== 0x30) throw new Error('Invalid tbsCertificate SEQUENCE.');
  const tbsChildren = readDerChildren(tbs.content);
  // tbsCertificate fields: [0] version (optional), serialNumber, signature, issuer, validity, subject, spki, ...
  let idx = 0;
  if (tbsChildren[0]?.tag === 0xa0) {
    idx = 1;
  }
  const subjectEl = tbsChildren[idx + 4];
  if (!subjectEl || subjectEl.tag !== 0x30) {
    throw new Error('Unable to extract subject Name DER from CA certificate.');
  }
  return Buffer.from(subjectEl.raw);
}

function computeSpkiKeyIdentifier(spkiDer: Buffer): Buffer {
  // Hash the public key BIT STRING bytes (standard 20-byte SKI using SHA-256 truncated to 20 bytes)
  const seq = readDerElement(spkiDer);
  const children = readDerChildren(seq.content);
  const bitStr = children[1];
  const keyBytes = bitStr && bitStr.content.length > 1 ? bitStr.content.subarray(1) : spkiDer;
  return createHash('sha256').update(keyBytes).digest().subarray(0, 20);
}

function encodeIpv6To16Bytes(ip: string): Buffer | null {
  const clean = ip.trim().replace(/^\[|\]$/g, '').toLowerCase();
  if (!isIPv6(clean)) return null;
  const halves = clean.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const lastRight = right[right.length - 1];
  if (lastRight && isIPv4(lastRight)) {
    right.pop();
    const octets = lastRight.split('.').map((o) => Number.parseInt(o, 10));
    right.push(((octets[0]! << 8) | octets[1]!).toString(16));
    right.push(((octets[2]! << 8) | octets[3]!).toString(16));
  }
  const missing = 8 - (left.length + right.length);
  if (missing < 0) return null;
  const groups = [...left, ...Array.from({ length: missing }, () => '0'), ...right];
  if (groups.length !== 8) return null;
  const out = Buffer.alloc(16);
  for (let i = 0; i < 8; i += 1) {
    const val = Number.parseInt(groups[i]!, 16);
    if (!Number.isInteger(val) || val < 0 || val > 0xffff) return null;
    out.writeUInt16BE(val, i * 2);
  }
  return out;
}

function derToPem(der: Buffer, label: string): string {
  const b64 = der.toString('base64');
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

function buildDistinguishedName(cn: string, org?: string): Buffer {
  const rdns: Buffer[] = [];
  if (org && org.trim()) {
    rdns.push(derSet([derSeq([derOid('2.5.4.10'), derUtf8String(org.trim())])]));
  }
  rdns.push(derSet([derSeq([derOid('2.5.4.3'), derUtf8String(cn)])]));
  return derSeq(rdns);
}

function buildSanExtension(
  cn: string,
  dnsNames?: readonly string[],
  ipAddresses?: readonly string[],
  includeLocalhostDefaults = true,
): Buffer | null {
  const sanItems: Buffer[] = [];
  const seenDns = new Set<string>();
  const rawDnsList = includeLocalhostDefaults
    ? [cn, 'localhost', ...(dnsNames ?? [])]
    : [...(dnsNames ?? [])];

  for (const rawDns of rawDnsList) {
    const dns = rawDns.trim().replace(/\.+$/, '').toLowerCase();
    if (!dns || isIPv4(dns) || isIPv6(dns) || seenDns.has(dns)) continue;
    // Skip non-DNS display labels containing spaces
    if (/\s/.test(dns)) continue;
    seenDns.add(dns);
    sanItems.push(derCtx(2, Buffer.from(dns, 'ascii'), false));
  }

  const seenIp = new Set<string>();
  const rawIpList = includeLocalhostDefaults
    ? ['127.0.0.1', ...(ipAddresses ?? [])]
    : [...(ipAddresses ?? [])];

  for (const rawIp of rawIpList) {
    const ip = rawIp.trim().replace(/^\[|\]$/g, '').toLowerCase();
    if (!ip || seenIp.has(ip)) continue;
    seenIp.add(ip);
    if (isIPv4(ip)) {
      const octets = ip.split('.').map((o) => Number.parseInt(o, 10));
      sanItems.push(derCtx(7, Buffer.from(octets), false));
    } else if (isIPv6(ip)) {
      const bytes16 = encodeIpv6To16Bytes(ip);
      if (bytes16) {
        sanItems.push(derCtx(7, bytes16, false));
      }
    }
  }

  if (sanItems.length === 0) return null;
  return derSeq([derOid('2.5.29.17'), derOctetString(derSeq(sanItems))]);
}

function createPositiveSerial(): Buffer {
  const serialBytes = randomBytes(16);
  serialBytes[0] = (serialBytes[0]! & 0x7f) || 0x01;
  return serialBytes;
}

// ---------------------------------------------------------------------------
// Public X.509 Certificate API
// ---------------------------------------------------------------------------

export function computeCertFingerprintSha256(certPem: string): string {
  const cert = new X509Certificate(certPem);
  return cert.fingerprint256.replace(/:/g, '').toLowerCase();
}

export interface GeneratedX509KeyPairCert {
  readonly certPem: string;
  readonly keyPem: string;
  readonly certFingerprintSha256: string;
  readonly validFrom: string;
  readonly validTo: string;
}

export interface GenerateSelfSignedTlsCertOptions {
  readonly commonName?: string | undefined;
  readonly organization?: string | undefined;
  readonly dnsNames?: readonly string[] | undefined;
  readonly ipAddresses?: readonly string[] | undefined;
  readonly validDays?: number | undefined;
  readonly includeClientAuth?: boolean | undefined;
  readonly nowMs?: number | undefined;
}

/**
 * Generates a self-signed X.509 v3 ECDSA P-256 TLS 1.3 certificate (1-year default validity)
 * using pure `node:crypto` with zero external tooling (`openssl` not required).
 */
export function generateSelfSignedTlsCert(
  opts: GenerateSelfSignedTlsCertOptions = {},
): GeneratedX509KeyPairCert {
  const kp = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spkiDer = kp.publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const sigAlgId = derSeq([derOid('1.2.840.10045.4.3.2')]); // ecdsa-with-SHA256

  const cn = opts.commonName?.trim() || hostname() || 'antigravity-remote';
  const subject = buildDistinguishedName(cn, opts.organization);

  const nowMs = opts.nowMs ?? Date.now();
  const validDays = Math.max(1, opts.validDays ?? 365);
  const notBefore = new Date(nowMs - 5 * 60_000);
  const notAfter = new Date(nowMs + validDays * 86_400_000);

  const ekuOids = [derOid('1.3.6.1.5.5.7.3.1')]; // id-kp-serverAuth
  if (opts.includeClientAuth) {
    ekuOids.push(derOid('1.3.6.1.5.5.7.3.2')); // id-kp-clientAuth
  }

  const ski = computeSpkiKeyIdentifier(spkiDer);
  const extensions: Buffer[] = [
    // basicConstraints (critical, CA:FALSE)
    derSeq([derOid('2.5.29.19'), Buffer.from([0x01, 0x01, 0xff]), derOctetString(derSeq([]))]),
    // keyUsage (critical, digitalSignature)
    derSeq([
      derOid('2.5.29.15'),
      Buffer.from([0x01, 0x01, 0xff]),
      derOctetString(derBitString(Buffer.from([0x80]), 7)),
    ]),
    // extKeyUsage
    derSeq([derOid('2.5.29.37'), derOctetString(derSeq(ekuOids))]),
    // subjectKeyIdentifier
    derSeq([derOid('2.5.29.14'), derOctetString(derOctetString(ski))]),
  ];

  const sanExt = buildSanExtension(cn, opts.dnsNames, opts.ipAddresses, true);
  if (sanExt) extensions.push(sanExt);

  const tbsCertificate = derSeq([
    derCtx(0, derIntegerSmall(2)), // v3
    derIntegerFromBytes(createPositiveSerial()),
    sigAlgId,
    subject,
    derSeq([derAsn1Time(notBefore), derAsn1Time(notAfter)]),
    subject,
    spkiDer,
    derCtx(3, derSeq(extensions)),
  ]);

  const signature = cryptoSign('sha256', tbsCertificate, kp.privateKey);
  const certDer = derSeq([tbsCertificate, sigAlgId, derBitString(signature)]);
  const certPem = derToPem(certDer, 'CERTIFICATE');
  const keyPem = kp.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

  return {
    certPem,
    keyPem,
    certFingerprintSha256: computeCertFingerprintSha256(certPem),
    validFrom: notBefore.toISOString(),
    validTo: notAfter.toISOString(),
  };
}

export interface GenerateFleetCaCertOptions {
  readonly commonName?: string | undefined;
  readonly organization?: string | undefined;
  readonly validDays?: number | undefined;
  readonly nowMs?: number | undefined;
}

/**
 * Generates a pure-Node X.509 v3 ECDSA P-256 Fleet Root CA (`CA:TRUE`, `keyCertSign`, `cRLSign`)
 * with 10-year default validity and zero `openssl` dependency.
 */
export function generateFleetCaCert(
  opts: GenerateFleetCaCertOptions = {},
): GeneratedX509KeyPairCert {
  const kp = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spkiDer = kp.publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const sigAlgId = derSeq([derOid('1.2.840.10045.4.3.2')]); // ecdsa-with-SHA256

  const cn = opts.commonName?.trim() || 'AntiGravity Remote Fleet CA';
  const subject = buildDistinguishedName(cn, opts.organization ?? 'AntiGravity Remote');

  const nowMs = opts.nowMs ?? Date.now();
  const validDays = Math.max(1, opts.validDays ?? 3650);
  const notBefore = new Date(nowMs - 5 * 60_000);
  const notAfter = new Date(nowMs + validDays * 86_400_000);

  const ski = computeSpkiKeyIdentifier(spkiDer);
  const extensions: Buffer[] = [
    // basicConstraints (critical, CA:TRUE, pathLenConstraint=0)
    derSeq([
      derOid('2.5.29.19'),
      Buffer.from([0x01, 0x01, 0xff]),
      derOctetString(derSeq([Buffer.from([0x01, 0x01, 0xff]), derIntegerSmall(0)])),
    ]),
    // keyUsage (critical, keyCertSign (bit 5 = 0x04) | cRLSign (bit 6 = 0x02) = 0x06, unusedBits=1)
    derSeq([
      derOid('2.5.29.15'),
      Buffer.from([0x01, 0x01, 0xff]),
      derOctetString(derBitString(Buffer.from([0x06]), 1)),
    ]),
    // subjectKeyIdentifier
    derSeq([derOid('2.5.29.14'), derOctetString(derOctetString(ski))]),
  ];

  const tbsCertificate = derSeq([
    derCtx(0, derIntegerSmall(2)), // v3
    derIntegerFromBytes(createPositiveSerial()),
    sigAlgId,
    subject,
    derSeq([derAsn1Time(notBefore), derAsn1Time(notAfter)]),
    subject,
    spkiDer,
    derCtx(3, derSeq(extensions)),
  ]);

  const signature = cryptoSign('sha256', tbsCertificate, kp.privateKey);
  const certDer = derSeq([tbsCertificate, sigAlgId, derBitString(signature)]);
  const certPem = derToPem(certDer, 'CERTIFICATE');
  const keyPem = kp.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

  return {
    certPem,
    keyPem,
    certFingerprintSha256: computeCertFingerprintSha256(certPem),
    validFrom: notBefore.toISOString(),
    validTo: notAfter.toISOString(),
  };
}

export interface IssueCaSignedTlsCertOptions {
  readonly caCertPem: string;
  readonly caKeyPem: string;
  readonly commonName?: string | undefined;
  readonly organization?: string | undefined;
  readonly dnsNames?: readonly string[] | undefined;
  readonly ipAddresses?: readonly string[] | undefined;
  readonly validDays?: number | undefined;
  /** Defaults to `true` so host/peer certs work seamlessly for mTLS server + client auth. */
  readonly serverAuth?: boolean | undefined;
  readonly clientAuth?: boolean | undefined;
  readonly includeLocalhostDefaults?: boolean | undefined;
  readonly nowMs?: number | undefined;
}

/**
 * Issues a CA-signed X.509 v3 ECDSA P-256 leaf certificate for mTLS (`serverAuth` + `clientAuth`)
 * with arbitrary DNS and IPv4/IPv6 SANs and zero `openssl` dependency.
 */
export function issueCaSignedTlsCert(
  opts: IssueCaSignedTlsCertOptions,
): GeneratedX509KeyPairCert {
  const caCert = new X509Certificate(opts.caCertPem);
  const caKey = createPrivateKey(opts.caKeyPem);
  const caPublicKey = createPublicKey(caKey);
  if (!caCert.checkPrivateKey(caKey)) {
    throw new Error('CA private key does not match the provided CA certificate.');
  }

  const caSpkiDer = caPublicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const caSki = computeSpkiKeyIdentifier(caSpkiDer);
  const issuerDer = extractSubjectNameDerFromCert(opts.caCertPem);

  const kp = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spkiDer = kp.publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const leafSki = computeSpkiKeyIdentifier(spkiDer);
  const sigAlgId = derSeq([derOid('1.2.840.10045.4.3.2')]); // ecdsa-with-SHA256

  const cn = opts.commonName?.trim() || hostname() || 'antigravity-remote-host';
  const subject = buildDistinguishedName(cn, opts.organization);

  const nowMs = opts.nowMs ?? Date.now();
  const validDays = Math.max(1, opts.validDays ?? 365);
  const notBefore = new Date(nowMs - 5 * 60_000);
  const notAfter = new Date(nowMs + validDays * 86_400_000);

  const ekuOids: Buffer[] = [];
  if (opts.serverAuth !== false) ekuOids.push(derOid('1.3.6.1.5.5.7.3.1')); // serverAuth
  if (opts.clientAuth !== false) ekuOids.push(derOid('1.3.6.1.5.5.7.3.2')); // clientAuth
  if (ekuOids.length === 0) ekuOids.push(derOid('1.3.6.1.5.5.7.3.1'));

  const extensions: Buffer[] = [
    // basicConstraints (critical, CA:FALSE)
    derSeq([derOid('2.5.29.19'), Buffer.from([0x01, 0x01, 0xff]), derOctetString(derSeq([]))]),
    // keyUsage (critical, digitalSignature)
    derSeq([
      derOid('2.5.29.15'),
      Buffer.from([0x01, 0x01, 0xff]),
      derOctetString(derBitString(Buffer.from([0x80]), 7)),
    ]),
    // extKeyUsage
    derSeq([derOid('2.5.29.37'), derOctetString(derSeq(ekuOids))]),
    // subjectKeyIdentifier
    derSeq([derOid('2.5.29.14'), derOctetString(derOctetString(leafSki))]),
    // authorityKeyIdentifier (keyIdentifier [0] IMPLICIT OCTET STRING)
    derSeq([derOid('2.5.29.35'), derOctetString(derSeq([derCtx(0, caSki, false)]))]),
  ];

  const sanExt = buildSanExtension(
    cn,
    opts.dnsNames,
    opts.ipAddresses,
    opts.includeLocalhostDefaults !== false,
  );
  if (sanExt) extensions.push(sanExt);

  const tbsCertificate = derSeq([
    derCtx(0, derIntegerSmall(2)), // v3
    derIntegerFromBytes(createPositiveSerial()),
    sigAlgId,
    issuerDer,
    derSeq([derAsn1Time(notBefore), derAsn1Time(notAfter)]),
    subject,
    spkiDer,
    derCtx(3, derSeq(extensions)),
  ]);

  const signature = cryptoSign('sha256', tbsCertificate, caKey);
  const certDer = derSeq([tbsCertificate, sigAlgId, derBitString(signature)]);
  const certPem = derToPem(certDer, 'CERTIFICATE');
  const keyPem = kp.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

  return {
    certPem,
    keyPem,
    certFingerprintSha256: computeCertFingerprintSha256(certPem),
    validFrom: notBefore.toISOString(),
    validTo: notAfter.toISOString(),
  };
}

export interface InspectedX509Cert {
  readonly subject: string;
  readonly issuer: string;
  readonly validFrom: string;
  readonly validTo: string;
  readonly daysRemaining: number;
  readonly expired: boolean;
  readonly isCa: boolean;
  readonly dnsNames: readonly string[];
  readonly ipAddresses: readonly string[];
  readonly fingerprintSha256: string;
  readonly issuedByCa?: boolean | undefined;
}

/**
 * Parses an X.509 certificate PEM using Node's native `X509Certificate` and returns
 * structured metadata including expiry, SANs, CA status, and optional CA chain check.
 */
export function inspectX509Cert(
  certPem: string,
  opts: { readonly caCertPem?: string | undefined; readonly nowMs?: number | undefined } = {},
): InspectedX509Cert {
  const cert = new X509Certificate(certPem);
  const nowMs = opts.nowMs ?? Date.now();
  const validFromMs = Date.parse(cert.validFrom);
  const validToMs = Date.parse(cert.validTo);
  const daysRemaining = Number.isFinite(validToMs)
    ? Math.floor((validToMs - nowMs) / 86_400_000)
    : -1;
  const expired = !Number.isFinite(validToMs) || nowMs >= validToMs || (Number.isFinite(validFromMs) && nowMs < validFromMs);

  const dnsNames: string[] = [];
  const ipAddresses: string[] = [];
  if (cert.subjectAltName) {
    for (const part of cert.subjectAltName.split(',')) {
      const trimmed = part.trim();
      if (trimmed.startsWith('DNS:')) {
        const val = trimmed.slice(4).trim();
        if (val) dnsNames.push(val);
      } else if (trimmed.startsWith('IP Address:')) {
        const val = trimmed.slice('IP Address:'.length).trim();
        if (val) ipAddresses.push(val);
      }
    }
  }

  let issuedByCa: boolean | undefined;
  if (opts.caCertPem) {
    try {
      const ca = new X509Certificate(opts.caCertPem);
      issuedByCa = cert.checkIssued(ca) && cert.verify(ca.publicKey);
    } catch {
      issuedByCa = false;
    }
  }

  return {
    subject: cert.subject,
    issuer: cert.issuer,
    validFrom: Number.isFinite(validFromMs) ? new Date(validFromMs).toISOString() : cert.validFrom,
    validTo: Number.isFinite(validToMs) ? new Date(validToMs).toISOString() : cert.validTo,
    daysRemaining,
    expired,
    isCa: cert.ca,
    dnsNames,
    ipAddresses,
    fingerprintSha256: cert.fingerprint256.replace(/:/g, '').toLowerCase(),
    ...(issuedByCa !== undefined ? { issuedByCa } : {}),
  };
}
