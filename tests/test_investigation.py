import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from macdbg.core import investigation, launch, scanning, state
from macdbg.core.trace_log import TraceLog


class EvidenceTests(unittest.TestCase):
    def test_image_string_offsets_include_padding_and_surrogate_pairs(self):
        for wide, codec in ((False, 'utf-8'), (True, 'utf-16-le')):
            first = 'Ā-first-😀'
            second = '東京-second'
            data = ('\0' * 512 + first + '\0\0' + second + '\0incomplete').encode(codec)
            rows = list(scanning.image_strings(data, 0x4000, minimum=5, wide=wide))
            self.assertEqual([text for _, text, _ in rows], [first, second])
            for addr, text, _ in rows:
                self.assertEqual(data.find(text.encode(codec)), addr - 0x4000)

    def test_finder_arguments_preserve_target_options(self):
        tail = ['--stop-at', 'loader', '/bin/fixture', '-AppleLanguages', '(en)',
                '-NSFoo', 'YES', '-psn_12', 'two words']
        self.assertEqual(launch.gui_arguments(['-psn_0_1', '-NSDocumentRevisionsDebugMode',
                                               'YES'] + tail), tail)
        self.assertEqual(launch.gui_arguments(tail[2:]), tail[2:])

    def test_launch_environment_and_explicit_override(self):
        with patch.dict(os.environ, {'DUMMY_PRIVATE_NAME':'test'}):
            self.assertNotIn('DUMMY_PRIVATE_NAME=test', launch.variables(launch.options()))
            self.assertIn('DUMMY_PRIVATE_NAME=test', launch.variables(launch.options(inherit=True)))
            self.assertIn('DATA=one=two', launch.variables(launch.options(environment='DATA=one=two')))
        for invalid in ('missing', '=x', 'NAME=bad\0value'):
            with self.assertRaises(ValueError):
                launch.options(environment=invalid)

    def test_string_offsets_and_encodings(self):
        for encoding,codec in [('utf8','utf-8'), ('utf16','utf-16-le')]:
            text = 'München / 東京'
            data = b'\x00\x00' + (text+'\0').encode(codec)
            rows = list(scanning.strings(data, 0x1000, encoding=encoding, terminated=True))
            self.assertIn({'addr':'0x1002', 'encoding':encoding, 'text':text}, rows)

    def test_export_includes_old_segments_and_escapes_report(self):
        with TemporaryDirectory() as directory, patch.object(state,'STATE_DIR',directory):
            identity = 'a'*32
            run = investigation.root()/identity
            (run/'artifacts').mkdir(parents=True)
            investigation.save_json(run/'sample.json',{'id':identity,'binary':'<script>bad()</script>'})
            (run/'artifacts'/'ignore').symlink_to(run/'sample.json')
            log = TraceLog(lambda: run, capacity=1)
            for i in range(10):
                if i==5:
                    log.reset()
                log.append('FILE',str(i))
            folder = Path(investigation.export(identity)['path'])
            calls = [json.loads(line)['call'] for line in (folder/'api-trace.jsonl').read_text().splitlines()]
            self.assertEqual(calls, [str(i) for i in range(10)])
            self.assertNotIn('<script>', (folder/'report.html').read_text())
            self.assertFalse((folder/'artifacts'/'ignore').exists())
            with self.assertRaises(ValueError):
                investigation.export('../outside')

    def test_launch_and_attach_breakpoint_lists_remain_separate(self):
        with TemporaryDirectory() as directory, patch.object(state,'STATE_DIR',directory):
            path = Path(directory)/'fixture'
            path.write_bytes(b'data')
            for attached in [False, True]:
                sample = state.load_for(str(path), attached=attached)
                sample.breakpoints.append(state.StoredBP(4+int(attached),'','',[],True))
                sample.save()
            self.assertEqual(state.load_for(str(path)).breakpoints[0].addr,4)
            self.assertEqual(state.load_for(str(path),attached=True).breakpoints[0].addr,5)
