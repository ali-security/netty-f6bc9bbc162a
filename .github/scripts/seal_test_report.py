#!/usr/bin/env python3
# Prints a compact surefire/failsafe summary (totals + every skipped test grouped by reason)
# from the JUnit XML reports, so the skip reasons are the last thing in the job log.
import collections
import glob
import os
import re
import xml.etree.ElementTree as ET

# Tests skipped by a bare JUnit assumption report only "assumption is not true/false" (or an empty
# AssertJ "assumption was not met due to: "). The condition each one checks, read from the test source:
ASSUMPTION_REASONS = {
    ('ConscryptSslEngineTest', 'testMasterKeyLogging'): 'assumeFalse(server provider is Conscrypt): Conscrypt has no master-key logging',
    ('JdkConscryptSslEngineInteropTest', 'testMasterKeyLogging'): 'assumeFalse(server provider is Conscrypt): Conscrypt has no master-key logging',
    ('OpenSslConscryptSslEngineInteropTest', 'testMasterKeyLogging'): 'assumeFalse(server provider is Conscrypt): Conscrypt has no master-key logging',
    'testMasterKeyLogging': 'assumeFalse(JDK server SSLEngine && javaVersion > 8): JDK 9+ blocks the reflective master-key access',
    'testBufferUnderflowPacketSizeDependency': 'assumeFalse(dst buffer already max size): Conscrypt reports BUFFER_OVERFLOW on a full-size buffer',
    'testConnectNotExists': 'assumeFalse(PlatformDependent.isWindows()): behaviour not supported on Windows',
    'testMulticast': 'assumeFalse(PlatformDependent.isWindows()): IPv6 multicast not supported on Windows',
    'testAutoCloseFalseDoesShutdownOutput': 'assumeFalse(PlatformDependent.isWindows()): Windows half-close behaves differently',
    'testSslRenegotiationRejected': 'assumeFalse(OpenSsl is BoringSSL): BoringSSL refuses renegotiation by design',
    'testPemEncodedOpenSsl': 'assumeFalse(OpenSsl.useKeyManagerFactory()): the loaded OpenSSL uses a KeyManagerFactory so the PEM path does not apply',
    'testPemEncodedOpenSslRef': 'assumeFalse(OpenSsl.useKeyManagerFactory()): the loaded OpenSSL uses a KeyManagerFactory so the PEM path does not apply',
    'testCapacityDecrease': 'assumeTrue(maxCapacity == Integer.MAX_VALUE): composite test buffers cannot use a bounded max capacity',
    'testCapacityEnforceMaxCapacity': 'assumeTrue(maxCapacity == Integer.MAX_VALUE): composite test buffers cannot use a bounded max capacity',
    'testCapacityIncrease': 'assumeTrue(maxCapacity == Integer.MAX_VALUE): composite test buffers cannot use a bounded max capacity',
    'testCapacityNegative': 'assumeTrue(maxCapacity == Integer.MAX_VALUE): composite test buffers cannot use a bounded max capacity',
    'testMaxFastWritableBytes': 'assumeTrue(maxCapacity == Integer.MAX_VALUE): composite test buffers cannot use a bounded max capacity',
    'testNioBuffer1': 'assumeTrue(nioBufferCount() == 1): a composite buffer spans several NIO buffers',
    'testToByteBuffer2': 'assumeTrue(nioBufferCount() == 1): a composite buffer spans several NIO buffers',
    'testToByteBuffer3': 'assumeTrue(nioBufferCount() == 1): a composite buffer spans several NIO buffers',
    'testChannelsIterator': 'assumeTrue(supportsChannelIteration()): DefaultEventLoop has no channel iteration',
    'testChannelsIteratorEmpty': 'assumeTrue(supportsChannelIteration()): DefaultEventLoop has no channel iteration',
    'testChannelsIteratorRemoveThrows': 'assumeTrue(supportsChannelIteration()): DefaultEventLoop has no channel iteration',
    'testSupportedCiphers': 'assumeTrue(exception != null): the JDK SSLEngine accepted TLS_DH_anon_WITH_DES_CBC_SHA without throwing',
    'testNotBoringAdd': 'assumeTrue(!OpenSsl.isBoringSSL()): checks the non-BoringSSL failure path but BoringSSL is loaded',
    'testWrapWithDifferentSizesSSLv3': 'assumeTrue(OpenSsl supports SSLv3): the loaded OpenSSL/BoringSSL has SSLv3 disabled',
    'testSimpleEcho': 'assumeTrue(TestUtils.isSctpSupported()): SCTP unavailable (no kernel SCTP module on the runner)',
    'testSimpleEchoUnordered': 'assumeTrue(TestUtils.isSctpSupported()): SCTP unavailable (no kernel SCTP module on the runner)',
    'testSniWithApnHandler': 'assumeTrue(ALPN available): JDK provider needs Jetty alpn-boot on Java 8',
    'testReceiveEmptyDatagrams': 'assumeThat(message doesNotContain "unsupported address type"): java.net.DatagramSocket cannot bind a DomainSocketAddress',
}
DNS_WINDOWS_ONLY = 'assumeThat(PlatformDependent.isWindows()).isTrue(): Windows-only hosts-file resolution test'
GENERIC = re.compile(r'^(Assumption failed: assumption is not (true|false)|assumption was not met due to:\s*)$')


_SOURCES = None
_ASSUME = re.compile(r'\bassume(?:True|False|That)\s*\((?:[^;"]|"[^"]*")*?\)\s*(?:\.\s*\w+\s*\((?:[^;"]|"[^"]*")*?\)\s*)*;', re.S)


def _sources():
    global _SOURCES
    if _SOURCES is None:
        _SOURCES = {}
        roots = glob.glob('**/src/test/java', recursive=True) + ['testsuite/src/main/java']
        for root in roots:
            for path in glob.glob(os.path.join(root, '**', '*.java'), recursive=True):
                _SOURCES.setdefault(os.path.basename(path)[:-5], path)
    return _SOURCES


_TEXT = {}


def _read(cls):
    if cls not in _TEXT:
        path = _sources().get(cls)
        _TEXT[cls] = ''
        if path:
            with open(path, encoding='utf-8', errors='replace') as f:
                _TEXT[cls] = f.read()
    return _TEXT[cls]


def _bodies(text, method):
    """Bodies of every method named `method` declared in `text`."""
    out = []
    for m in re.finditer(r'[\w>\]]\s+' + re.escape(method) + r'\s*\([^;{]*\)\s*(?:throws[^{;]*)?\{', text):
        depth, i = 1, m.end()
        while i < len(text) and depth:
            depth += {'{': 1, '}': -1}.get(text[i], 0)
            i += 1
        out.append(text[m.end():i])
    return out


def _chain(cls):
    chain = []
    while cls and cls not in chain and len(chain) < 8:
        chain.append(cls)
        m = re.search(r'\bclass\s+' + re.escape(cls) + r'\b[^{]*?\bextends\s+([\w.]+)', _read(cls))
        cls = m.group(1).rsplit('.', 1)[-1] if m else None
    return chain


def _assumes_in(chain, names, depth=2):
    found = []
    for name in names:
        owners = chain
        if '.' in name:  # Class.method( call
            owner, name = name.split('.', 1)
            owners = [owner]
        else:  # statically imported helper (import static ...Owner.name;)
            for cls in chain:
                m = re.search(r'import\s+static\s+[\w.]*?\.(\w+)\.' + re.escape(name) + r'\s*;', _read(cls))
                if m:
                    owners = chain + [m.group(1)]
                    break
        for cls in owners:
            for body in _bodies(_read(cls), name):
                found += [' '.join(a.split()) for a in _ASSUME.findall(body)]
                if not found and depth:
                    calls = set(re.findall(r'(?<![\w.])((?:[A-Z]\w*\.)?[a-z]\w*)\s*\(', body)) - {name}
                    found += _assumes_in(chain, sorted(calls), depth - 1)
            if found:
                return found
    return found


def assumption_from_source(cls, method):
    """The assume*() call a messageless assumption skip came from, read from the test source."""
    chain = _chain(cls)
    text = '\n'.join(_read(c) for c in chain)
    setup = [m.group(1) for m in re.finditer(r'@Before(?:All|Each)[^(]*?\b(\w+)\s*\(', text)]
    names = setup if '.' in method else [method]
    found = _assumes_in(chain, names) or (_assumes_in(chain, setup) if '.' not in method else [])
    if not found:
        return None
    return 'assumption in test source: ' + ' / '.join(dict.fromkeys(a[:110] for a in found[:3]))


def explain(cls, method, reason):
    if not GENERIC.match(reason):
        if re.search(r' is @Disabled$', reason):
            return '@Disabled by upstream in the test source (no reason given)'
        return reason[:160]
    if cls == 'DnsNameResolverTest' and method.startswith('testResolve'):
        return DNS_WINDOWS_ONLY
    known = ASSUMPTION_REASONS.get((cls, method)) or ASSUMPTION_REASONS.get(method)
    if known:
        return known
    try:
        return assumption_from_source(cls, method) or reason
    except Exception:  # never let the report fail the job
        return reason


totals = collections.Counter()
skipped = collections.defaultdict(set)
for path in glob.glob('**/target/*-reports/TEST-*.xml', recursive=True):
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError:
        continue
    for tc in root.iter('testcase'):
        totals['run'] += 1
        if tc.find('failure') is not None:
            totals['failures'] += 1
        if tc.find('error') is not None:
            totals['errors'] += 1
        sk = tc.find('skipped')
        if sk is not None:
            totals['skipped'] += 1
            raw = (sk.get('message') or (sk.text or '').strip() or 'no reason reported').splitlines()[0]
            cls = tc.get('classname', '?').rsplit('.', 1)[-1]
            method = re.split(r'[({\[]', tc.get('name', '?'))[0]
            skipped[explain(cls, method, raw)].add(cls + '#' + method)

print('==== SEAL TEST SUMMARY ====')
print('Tests run: %d, Passed: %d, Failures: %d, Errors: %d, Skipped: %d' % (
    totals['run'], totals['run'] - totals['failures'] - totals['errors'] - totals['skipped'],
    totals['failures'], totals['errors'], totals['skipped']))
if os.path.isdir('testsuite-http2/target'):
    print('h2spec: cases listed in testsuite-http2/pom.xml <excludeSpecs> (upstream\'s known HTTP/2 spec deviations) are '
          'reported by h2spec-maven-plugin as "ignored"; any other failing case fails the build.')
print('==== SKIPPED TESTS BY REASON ====')
for reason, names in sorted(skipped.items(), key=lambda kv: -len(kv[1])):
    listed = ', '.join(sorted(names))
    if len(listed) > 600:
        listed = listed[:600] + ' ...'
    print('SKIPPED [%s]: %s' % (reason, listed))
