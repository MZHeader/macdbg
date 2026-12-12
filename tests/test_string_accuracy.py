"""Address and content checks using only synthetic byte sequences."""
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from macdbg.core import scanning
from macdbg.core.pointer_preview import preview_address


BASE = 0x10000


def live(parts, encoding):
    dbg = SimpleNamespace(last_scan={'hits': []})
    with patch.object(scanning, 'chunks', return_value=parts):
        rows = scanning.live_strings(dbg, 5, 1 << 20, None, encoding, None, None)
    return rows, dbg.last_scan['hits']


class StringAccuracyTests(unittest.TestCase):
    def test_filtered_image_pages_keep_original_addresses_across_sections(self):
        from macdbg.core.debugger import Debugger
        d = Debugger.__new__(Debugger)
        d.target = Mock()
        image = d.target.FindModule.return_value
        image.GetNumSections.return_value = 2
        image.GetSectionAtIndex.side_effect = lambda n: n
        sections = [[(BASE, 'Façade', 'utf8'), (BASE+10, 'other', 'ASCII')],
                    [(BASE+16, 'FAÇADE two', 'utf16'), (BASE+40, 'façade three', 'utf8')]]
        d._image_strings_in = lambda index, _: iter(sections[index])
        self.assertEqual(d.extract_strings(offset=1, limit=1, query='façade', with_encoding=True),
                         [sections[1][0]])
        self.assertEqual(d.extract_strings(offset=2, limit=5, query='FAÇADE'),
                         [(BASE+40, 'façade three')])
        self.assertEqual(d.extract_strings(offset=4), [])
        self.assertEqual(len(d.extract_strings()), 4)

    def test_binary_neighbors_and_multibyte_offsets(self):
        words = ['☀ München', '東京-😀-終', 'After']
        data = b'\xff' + b'\0\x80'.join(s.encode() for s in words) + b'\0'
        rows = list(scanning.strings(data, BASE, terminated=True))
        self.assertEqual([r['text'] for r in rows], words)
        for row in rows:
            self.assertEqual(int(row['addr'], 16), BASE + data.index(row['text'].encode()))
        self.assertFalse(list(scanning.strings(b'Hello\xff\0', BASE, terminated=True)))

    def test_wide_alignment_and_split_terminator_produce_one_hit(self):
        for offset in (0, 1):
            for text in ('ABCDEFGH', 'Wide-東京 😀', 'A東京BCDEF'):
                raw = bytes(offset) + (text + '\0').encode('utf-16-le') + bytes(4)
                for split in range(1, len(raw)):
                    with self.subTest(offset=offset, text=text, split=split):
                        rows, _ = live([(BASE, raw[:split], BASE),
                                        (BASE+split, raw[split:], BASE)], 'utf16')
                        self.assertEqual(rows, [(BASE+offset, text)])

    def test_utf16_offsets_after_surrogates_and_invalid_units(self):
        prefix = '😀😀\0\udc00'.encode('utf-16-le', 'surrogatepass')
        text = '一二一二一二'
        data = prefix + (text+'\0').encode('utf-16-le')
        rows = list(scanning.strings(data, BASE, encoding='utf16'))
        self.assertIn({'addr':hex(BASE+len(prefix)), 'encoding':'utf16', 'text':text}, rows)

    def test_cross_region_metadata_uses_the_start_of_a_match(self):
        word = 'Test Café'
        raw = word.encode() + b'\0'
        first = (BASE, b'\0' + raw[:-2], BASE)
        second = (BASE + len(first[1]), raw[-2:], BASE + len(first[1]))
        rows, metadata = live([first, second], 'utf8')
        self.assertEqual(rows, [(BASE+1, word)])
        self.assertEqual(metadata[0]['region'], hex(BASE))
        dbg = SimpleNamespace(last_scan={'hits':[], 'bytes_scanned':len(raw)+1})
        with patch.object(scanning, 'chunks', return_value=[first, second]):
            matches, _ = scanning.search(dbg, raw, 10, 64, 'all', None, None, None)
        self.assertEqual(matches, [BASE+1])
        self.assertEqual(dbg.last_scan['hits'][0]['region'], hex(BASE))
        rows, _ = live([first, (second[0]+1, second[1], second[2]+1)], 'utf8')
        self.assertEqual(rows, [])

    def test_preview_limit_does_not_drop_a_valid_multibyte_prefix(self):
        word = 'x' * 8191 + '字'
        rows, _ = live([(BASE, word.encode(), BASE), (BASE+8194, b'\0', BASE)], 'utf8')
        self.assertEqual(rows, [(BASE, 'x' * 8191)])
        raw = ('x' * 63 + '字').encode()
        result = preview_address(BASE, None, lambda addr, size: raw[:size])
        self.assertEqual(result.text, '"' + 'x' * 63 + '"…')
        self.assertIsNone(result.string)

    def test_pointer_preview_wide_strings_and_numeric_words(self):
        target = Mock()
        resolved = target.ResolveLoadAddress.return_value
        resolved.GetSection.return_value.GetName.return_value = '__ustring'
        resolved.GetSymbol.return_value.IsValid.return_value = False
        raw = '東京の文字列 😀\0'.encode('utf-16-le')
        self.assertEqual(preview_address(BASE, target, lambda *_:raw).string, '東京の文字列 😀')
        raw = '東京\0'.encode('utf-16-le')
        self.assertEqual(preview_address(BASE, target, lambda *_:raw).string, '東京')
        self.assertIsNone(preview_address(BASE + 1, target, lambda *_:raw[1:]).string)
        wide = 'Wide-東京 😀\0'.encode('utf-16-le')
        self.assertEqual(preview_address(BASE, None, lambda *_:wide).string, 'Wide-東京 😀')
        for word in (0, 1, 0x1122334455667788, 0x0044004300420041, BASE+16):
            data = word.to_bytes(8,'little') + bytes(24)
            result = preview_address(BASE, None, lambda addr, size:data if addr == BASE else b'')
            self.assertIsNone(result.string)
            self.assertEqual(result.text, f'[{word:#x}]')
