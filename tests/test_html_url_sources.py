import pytest
from app.services.evidence.htmlparser import HTMLEmailParser

def test_html_url_sources():
    html_content = '''
    <html>
      <body>
        <a href="https://example.com/link">Link</a>
        <iframe src="https://example.com/iframe"></iframe>
        <form action="https://example.com/form"></form>
        <div style="background-image: url('https://example.com/css')"></div>
      </body>
    </html>
    '''
    parser = HTMLEmailParser()
    doc = parser.parse(html_content)

    locations = {record.url: record.location for record in doc.url_records}

    assert locations.get("https://example.com/link") == "html_anchor"
    assert locations.get("https://example.com/iframe") == "iframe"
    assert locations.get("https://example.com/form") == "form_action"
    assert locations.get("https://example.com/css") == "css"
