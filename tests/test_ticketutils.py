import os
from pathlib import Path

from minikerberos.common.kirbi import Kirbi
from minikerberos.protocol.encryption import Enctype, Key
from minikerberos.protocol import ticketutils
from minikerberos.protocol.ticketutils import construct_apreq_from_ticket


def test_construct_apreq_channel_binding_allows_md5_in_fips(monkeypatch):
    kirbi = Kirbi.from_file(str(
        Path(__file__).parent / 'testdata' / 'kirbi' / '[0;3e7]-0-2-40a10000.kirbi'
    ))
    ticket_data = kirbi.kirbiobj['tickets'][0].dump()
    real_md5 = ticketutils.hashlib.md5

    def fips_md5(data, *, usedforsecurity=True):
        if usedforsecurity is not False:
            raise ValueError('MD5 is unavailable in FIPS mode')
        return real_md5(data)

    monkeypatch.setattr(ticketutils.hashlib, 'md5', fips_md5)
    apreq = construct_apreq_from_ticket(
        ticket_data,
        Key(Enctype.AES256, os.urandom(32)),
        'TEST.CORP',
        'victim',
        flags=0,
        seq_number=1,
        ap_opts=[],
        cb_data=b'channel-binding',
    )
    assert apreq
