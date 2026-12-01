
import tempfile
from pathlib import Path
import unittest

from src.techexpert import profiles


class PortalSourceStatusTests(unittest.TestCase):
    def test_check_persists_only_for_the_exact_saved_source_and_revision(self):
        from src.techexpert import portal_source_status

        with tempfile.TemporaryDirectory() as home:
            state = Path(home)
            view = dict(schema_version=1, name='Example',
                bases=[dict(id='ib', name='Example', mode='file', connection='C:/IB')],
                sources=[dict(id='tj', type='tj', path='C:/logs', host='', base_ids=['ib'], settings={})])
            profile = profiles.save_profile(state, view)
            altered = dict(view, sources=[dict(view['sources'][0], path='C:/other')])
            result = dict(status='header_seen', detail='not stored')
            portal_source_status.record(state, profile, altered, 'tj', None, result)
            self.assertEqual(portal_source_status.read(state, profile), [])
            portal_source_status.record(state, profile, view, 'tj', None, result)
            summary, = portal_source_status.read(state, profile)
            self.assertEqual(summary['status'], 'header_seen')
            self.assertEqual(summary['source_id'], 'tj')
            self.assertNotIn('detail', summary)
            self.assertEqual(portal_source_status.read(state, dict(profile, revision=profile['revision']+1)), [])


if __name__ == '__main__':
    unittest.main()
