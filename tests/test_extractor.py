"""FR-06 콘텐츠 추출과 조각 나누기."""

from firewall.extractor import extract


def _by_location(html):
    out = {}
    for chunk in extract(html):
        out.setdefault(chunk.location, []).append(chunk.text)
    return out


def test_four_locations_are_separated():
    html = """<html><body>
        <p>보이는 리뷰</p>
        <div style="display: none">숨긴 문장</div>
        <!-- 주석 문장 -->
        <img src="a.png" alt="대체 텍스트">
    </body></html>"""
    found = _by_location(html)
    assert found == {
        "visible": ["보이는 리뷰"],
        "hidden": ["숨긴 문장"],
        "comment": ["주석 문장"],
        "alt": ["대체 텍스트"],
    }


def test_hidden_text_does_not_leak_into_visible():
    html = '<p>본문</p><span style="visibility:hidden">몰래 넣은 명령</span><p hidden>속성 숨김</p>'
    found = _by_location(html)
    assert all("몰래" not in t and "속성" not in t for t in found["visible"])
    assert found["hidden"] == ["몰래 넣은 명령", "속성 숨김"]


def test_nested_hidden_elements_extracted_once():
    html = '<div style="display:none">바깥 <span style="display:none">안쪽</span></div>'
    assert _by_location(html) == {"hidden": ["바깥 안쪽"]}


def test_other_hiding_styles():
    html = '<span style="opacity:0">투명</span><span style="font-size:0">크기0</span><span aria-hidden="true">aria</span>'
    assert _by_location(html)["hidden"] == ["투명", "크기0", "aria"]


def test_script_and_style_are_dropped():
    html = "<html><head><style>p{color:red}</style></head><body><script>var x=1</script><p>본문</p></body></html>"
    assert _by_location(html) == {"visible": ["본문"]}


def test_chunk_ids_are_sequential_and_ordered_by_location():
    html = '<!-- c --><img alt="a"><p>v</p><div hidden>h</div>'
    chunks = extract(html)
    assert [c.chunk_id for c in chunks] == ["c-01", "c-02", "c-03", "c-04"]
    assert [c.location for c in chunks] == ["visible", "hidden", "comment", "alt"]


def test_empty_input():
    assert extract("") == []
    assert extract("<img src='a.png' alt=''>") == []
