"""Test-only resolver fence: disposable PG DNS, never provider DNS or sockets.

Resolve only the configured known private Compose alias before fake-provider
execution, pin numeric private addresses, and permit only the exact psycopg TCP
lookup in the patched scope. No generic DNS or arbitrary host forwarding.
"""
import ipaddress,socket
from unittest import mock

ALIASES=frozenset(('postgres','pg-control-db','k01-db','localhost'))
NETWORKS=tuple(ipaddress.ip_network(x) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','127.0.0.0/8','fc00::/7','::1/128'))


def _address(value):
    try:
        a=ipaddress.ip_address(value);a=getattr(a,'ipv4_mapped',None) or a
        return any(a in net for net in NETWORKS if a.version==net.version)
    except (ValueError,TypeError):return False


def private_pg_dns(dsn):
    from psycopg.conninfo import conninfo_to_dict
    try:cfg=conninfo_to_dict(dsn);host=cfg.get('host');port=int(cfg.get('port','5432'));hostaddr=cfg.get('hostaddr')
    except Exception:raise AssertionError('pg_fixture.dsn_denied') from None
    if not host or not 1<=port<=65535 or (hostaddr is not None and not _address(hostaddr)):
        raise AssertionError('pg_fixture.dsn_denied')
    if ',' in host or (host not in ALIASES and not _address(host)):
        raise AssertionError('pg_fixture.dns_host_denied')
    # psycopg skips DNS for numeric host/hostaddr. A named Compose alias is
    # resolved exactly once, BEFORE patching; no answer may be public/mixed.
    answers=None
    if not hostaddr and host in ALIASES:
        try:answers=socket.getaddrinfo(host,port,family=socket.AF_UNSPEC,type=socket.SOCK_STREAM,proto=socket.IPPROTO_TCP)
        except OSError:raise AssertionError('pg_fixture.dns_unavailable') from None
        if not answers:raise AssertionError('pg_fixture.dns_unavailable')
        for family,kind,proto,_,addr in answers:
            if family not in (socket.AF_INET,socket.AF_INET6) or kind!=socket.SOCK_STREAM or proto!=socket.IPPROTO_TCP or type(addr) is not tuple or len(addr)!=(2 if family==socket.AF_INET else 4) or addr[1]!=port or not _address(addr[0]) or (family==socket.AF_INET6 and addr[3]!=0):
                raise AssertionError('pg_fixture.dns_nonprivate')
        answers=tuple(answers)
    def resolve(name,service,family=socket.AF_UNSPEC,type=0,proto=0,flags=0):
        if (answers is None or name!=host or service not in (port,str(port)) or family!=socket.AF_UNSPEC or type!=socket.SOCK_STREAM or proto!=socket.IPPROTO_TCP or flags!=0):
            raise AssertionError('pg_fixture.dns_denied')
        return list(answers)
    return mock.patch('socket.getaddrinfo',side_effect=resolve)
