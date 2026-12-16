"""Named profile saves retain their exact references and leave the active profile alone."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src.techexpert import profile_catalogue, profile_setup, profiles, update_state
from src.techexpert.inputs import InputError


class NamedConnectionTests(unittest.TestCase):
    def setUp(self):
        storage = tempfile.TemporaryDirectory()
        self.addCleanup(storage.cleanup)
        self.state = Path(storage.name) / 'state'
        self.active = profiles.save_profile(self.state, self.view('Existing', 'original'))

    @staticmethod
    def view(name, server):
        return dict(schema_version=1, name=name, bases=[
            dict(id='accounting', name=name, mode='server', connection=f'Srvr={server};Ref=accounting')
        ], sources=[])

    def preview(self, name, server, connection_id='new'):
        selected = profile_setup.inspect(self.state, connection_id=connection_id)
        return profile_setup.preview(self.state, dict(selection=selected['selection'], edit={'view': self.view(name, server)}))

    def apply(self, plan):
        return profile_setup.apply(self.state, plan['plan'], expected_sha256=plan['plan_sha256'])

    def test_two_same_names_have_independent_revisions_and_original_replays(self):
        empty = profile_catalogue.listing(self.state)
        self.assertEqual(empty['connections'], [])
        self.assertEqual(empty['active_profile']['profile_revision'], self.active['revision'])
        self.assertFalse((self.state / 'profile-catalogue').exists())

        first_plan = self.preview('Accounting', 'server-one')
        first = self.apply(first_plan)
        second = self.apply(self.preview('Accounting', 'server-two'))
        self.assertNotEqual(first['connection_id'], second['connection_id'])
        self.assertEqual(self.apply(first_plan), dict(first, replayed=True))
        listed = profile_catalogue.listing(self.state)
        self.assertEqual(listed['catalogue_revision'], 2)
        self.assertEqual([item['name'] for item in listed['connections']], ['Accounting', 'Accounting'])
        self.assertEqual([item['bases'][0]['connection'] for item in listed['connections']],
                         ['Srvr=server-one;Ref=accounting', 'Srvr=server-two;Ref=accounting'])
        self.assertEqual(profiles.load_profile(self.state), self.active)

    def test_revision_resolution_preserves_the_previous_connection_snapshot(self):
        saved = self.apply(self.preview('Original', 'source'))
        old = profile_catalogue.listing(self.state)['connections'][0]['reference']
        stale = self.preview('Another edit', 'other', saved['connection_id'])
        revised = self.apply(self.preview('Renamed', 'replacement', saved['connection_id']))
        current = profile_catalogue.listing(self.state)['connections'][0]['reference']
        self.assertEqual(current['connection_id'], old['connection_id'])
        self.assertEqual(current['profile_revision'], revised['profile_revision'])
        self.assertEqual(profile_catalogue.resolve(self.state, old)['name'], 'Original')
        self.assertEqual(profile_catalogue.resolve(self.state, current)['name'], 'Renamed')
        with self.assertRaises(profiles.ProfileRevisionConflict):
            self.apply(stale)
        with self.assertRaisesRegex(InputError, 'outside this catalogue'):
            profile_catalogue.resolve(self.state, dict(old, executor='other-executor'))
        self.assertEqual(profiles.load_profile(self.state), self.active)

    def test_archiving_the_selected_revision_preserves_history_and_other_connections(self):
        plan = self.preview('Original', 'sender')
        self.apply(plan)
        saved = self.apply(self.preview('Receiver', 'receiver'))
        first, second = [entry['reference'] for entry in profile_catalogue.listing(self.state)['connections']]
        stale = self.preview('Concurrent edit', 'new-sender', first['connection_id'])
        with self.assertRaises(profiles.ProfileRevisionConflict):
            profile_catalogue.archive(self.state, first, expected_revision=1)
        self.assertEqual(profile_catalogue.archive(self.state, first, expected_revision=2),
                         dict(status='archived', replayed=False))
        self.assertEqual(profile_catalogue.archive(self.state, first, expected_revision=2),
                         dict(status='archived', replayed=True))
        listing = profile_catalogue.listing(self.state)
        self.assertEqual(listing['catalogue_revision'], 3)
        self.assertEqual([entry['reference'] for entry in listing['connections']], [second])
        self.assertEqual(profile_catalogue.resolve(self.state, first)['name'], 'Original')
        self.assertEqual(profile_catalogue.resolve(self.state, second)['revision'], saved['profile_revision'])
        self.assertEqual(self.apply(plan)['replayed'], True)
        with self.assertRaises(profiles.ProfileRevisionConflict):
            self.apply(stale)
        with self.assertRaises(InputError):
            profile_setup.inspect(self.state, connection_id=first['connection_id'])
        self.apply(self.preview('New sender', 'replacement'))
        observed = update_state.inspect_state(self.state)
        self.assertEqual(observed['schemata']['profile-catalogue'], [2])
        metadata = dict(version='0.94.0', state_contract=update_state.STATE_CONTRACT, knowledge_schema=1)
        self.assertFalse(update_state.supports(metadata, observed['schemata'], profile_catalogue_schemas=[1]))
        self.assertTrue(update_state.supports(metadata, observed['schemata'], profile_catalogue_schemas=[1, 2]))
        self.assertEqual(profiles.load_profile(self.state), self.active)

    def test_incomplete_publish_keeps_snapshot_and_retry_publishes_only_one(self):
        plan = self.preview('One connection', 'dev')
        with patch.object(profile_catalogue.fs, 'write', side_effect=OSError('interrupted registry publish')):
            with self.assertRaisesRegex(OSError, 'interrupted'):
                self.apply(plan)
        self.assertEqual(profile_catalogue.listing(self.state)['connections'], [])
        self.assertEqual(profiles.load_profile(self.state, revision=2)['name'], 'One connection')
        result = self.apply(plan)
        self.assertEqual(result['profile_revision'], 3)
        self.assertEqual(len(profile_catalogue.listing(self.state)['connections']), 1)
        self.assertEqual(self.apply(plan), dict(result, replayed=True))
        observed = update_state.inspect_state(self.state)
        self.assertEqual(observed['schemata']['profile-catalogue'], [1])
        metadata = dict(version='0.94.0', state_contract=update_state.STATE_CONTRACT, knowledge_schema=1)
        self.assertFalse(update_state.supports(metadata, observed['schemata']))
        self.assertTrue(update_state.supports(metadata, observed['schemata'], profile_catalogue_schemas=[1]))
        self.assertEqual(profiles.load_profile(self.state), self.active)
