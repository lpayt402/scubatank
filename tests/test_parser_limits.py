"""Parser budgets are applied while consuming JSON, before full allocation."""
import hashlib
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scubatank.evidence import EvidenceError, MAX_BYTES, MAX_VALUES, local_path, read_json, read_json_with_hash

ROOT = Path(__file__).resolve().parents[1]


class ParserLimits(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=ROOT / '.build')
        self.path = Path(self.temp.name) / 'evidence.json'

    def tearDown(self):
        self.temp.cleanup()

    def write(self, text):
        self.path.write_text(text, encoding='utf-8')
        return self.path

    def test_budget_is_one_million_values_and_file_limit_stays_16_mib(self):
        self.assertEqual(MAX_VALUES, 1_000_000)
        self.assertEqual(MAX_BYTES, 16 * 1024 * 1024)

    def test_exact_value_budget_accepts_containers_and_all_scalar_types(self):
        with patch('scubatank.evidence.MAX_VALUES', 8):
            self.assertEqual(read_json(self.write('[null,true,false,1,2.5,"text",{}]')), [None, True, False, 1, 2.5, 'text', {}])

    def test_over_budget_rejects_each_scalar_type(self):
        for scalar in ('null', 'true', 'false', '1', '2.5', '"text"', '{}', '[]'):
            with self.subTest(scalar=scalar), patch('scubatank.evidence.MAX_VALUES', 2):
                with self.assertRaisesRegex(EvidenceError, 'value/record'):
                    read_json(self.write('[' + scalar + ',' + scalar + ']'))

    def test_budget_interrupts_before_outer_object_is_constructed(self):
        with patch('scubatank.evidence.MAX_VALUES', 3), patch('scubatank.evidence._pairs') as pairs:
            with self.assertRaisesRegex(EvidenceError, 'value/record'):
                read_json(self.write('{"long":[0,0,0,0,0]}'))
            pairs.assert_not_called()

    def test_value_limit_applies_before_later_syntax_is_consumed(self):
        with patch('scubatank.evidence.MAX_VALUES', 3):
            with self.assertRaisesRegex(EvidenceError, 'value/record'):
                read_json(self.write('[0,0,0,this trailing text is not JSON]'))

    def test_exact_million_values_accepted_below_file_budget(self):
        self.write('[' + ','.join('0' for _ in range(MAX_VALUES - 1)) + ']')
        self.assertEqual(len(read_json(self.path)), MAX_VALUES - 1)

    def test_snapshot_hash_still_matches_exact_bytes(self):
        self.write('{"text":"example"}')
        value, digest = read_json_with_hash(self.path)
        self.assertEqual(value, {'text': 'example'})
        self.assertEqual(digest, hashlib.sha256(self.path.read_bytes()).hexdigest())

    def test_parent_traversal_rejected_before_filesystem_inspection(self):
        with patch.object(Path, 'lstat') as inspect:
            with self.assertRaisesRegex(EvidenceError, 'parent traversal'):
                local_path(ROOT / 'possible-junction' / '..' / 'export.json')
            inspect.assert_not_called()

    def test_ancestor_reparse_rejected_before_lstat_can_enter_target(self):
        path = Path(ROOT.anchor) / 'synthetic-junction' / 'export.json'
        calls = []
        def inspect(candidate):
            calls.append(candidate)
            if candidate == path.parent:
                return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0x400)
            if candidate == path:
                self.fail('Leaf lstat followed a reparse ancestor')
            return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0)
        with patch.object(Path, 'lstat', inspect):
            with self.assertRaisesRegex(EvidenceError, 'reparse'):
                local_path(path)
        self.assertNotIn(path, calls)


if __name__ == '__main__':
    unittest.main()
