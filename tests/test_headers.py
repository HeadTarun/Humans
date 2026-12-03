import email

from app.contracts.headers import HeaderSet
from app.services.ingestion.parser import EmailParser


def _make_message(**headers):
    msg = email.message.EmailMessage(policy=email.policy.default)
    for name, value in headers.items():
        if value is not None:
            msg[name] = value
    return msg


def test_header_set_extracts_simple_recipient_and_subject_values():
    msg = _make_message(
        From='sender@example.com',
        To='alice@example.com',
        Cc='bob@example.com, carol@example.com',
        Subject='Urgent review',
        Received='from mail.example.com by mx.example.com with SMTP id 123; Tue, 12 Oct 2021 10:00:00 +0000',
    )

    parsed = EmailParser(storage_dir='/tmp/test_headers_emails').parse(msg.as_bytes())
    headers = parsed.headers

    assert headers.from_address == 'sender@example.com'
    assert headers.to == 'alice@example.com'
    assert headers.cc == 'bob@example.com, carol@example.com'
    assert headers.subject == 'Urgent review'
    assert headers.received_hops
    assert headers.received_hops[0].from_host == 'mail.example.com'
    assert headers.received_hops[0].by_host == 'mx.example.com'


def test_multiple_received_headers_are_preserved_in_order():
    msg = _make_message(
        From='sender@example.com',
        To='alice@example.com',
        Subject='Test',
    )
    msg.add_header('Received', 'from first.example.com by relay.example.com with SMTP; Tue, 12 Oct 2021 10:00:00 +0000')
    msg.add_header('Received', 'from second.example.com by mx.example.com with SMTP; Tue, 12 Oct 2021 10:01:00 +0000')

    parsed = EmailParser(storage_dir='/tmp/test_headers_emails').parse(msg.as_bytes())
    assert len(parsed.headers.received_hops) == 2
    assert parsed.headers.received_hops[0].from_host == 'first.example.com'
    assert parsed.headers.received_hops[1].from_host == 'second.example.com'


def test_folded_and_encoded_subject_decodes_correctly():
    msg = _make_message(
        From='sender@example.com',
        To='alice@example.com',
        Subject='=?UTF-8?B?VVJHRU5UIFVOSVFVRSBTVUJKRUNUIFRFU1Q=?=',
    )

    parsed = EmailParser(storage_dir='/tmp/test_headers_emails').parse(msg.as_bytes())
    assert parsed.headers.subject == 'URGENT UNIQUE SUBJECT TEST'


def test_missing_to_and_cc_are_none():
    msg = _make_message(
        From='sender@example.com',
        Subject='No recipients',
    )

    parsed = EmailParser(storage_dir='/tmp/test_headers_emails').parse(msg.as_bytes())
    assert parsed.headers.to is None
    assert parsed.headers.cc is None
