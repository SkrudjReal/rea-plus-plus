"""Private worker ownership and supervisor-protocol regression checks."""
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location('assist_worker', Path(__file__).with_name('assist_worker.py'))
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)


class ExecutableTests(unittest.TestCase):
    def test_batch_executables_rejected_before_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            for name in ('idat.exe', 'IDAT64.EXE', 'ida.exe'):
                path = Path(directory) / name
                path.touch()
                if name == 'ida.exe':
                    self.assertEqual(worker.find_ida(path), str(path))
                else:
                    with self.assertRaisesRegex(ValueError, 'REA_IDA_EXECUTABLE.*ida[.]exe'):
                        worker.find_ida(path)


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.input = Path(self.directory.name)/'sample with spaces.exe'
        self.input.write_bytes(b'owned sample bytes')
        self.process = Mock(pid=456)
        self.process.poll.return_value = None
        self.process.wait.return_value = 0
        self.bridge = Mock(target=None)
        self.bridge.rpc.return_value = {'sessions': 'unused'}
        self.bridge.payload.return_value = json.dumps([
            {'database_id': 'external-database'}, {'database_id': 'owned-database'}])
        def probe(name, args):
            owned = self.bridge.target == 'owned-database'
            return json.dumps({'pid':456 if owned else 77, 'input':str(self.input),
                'sha256':worker.input_digest(self.input), 'ready':True})
        self.bridge.tool.side_effect = probe
        self.bridge.metadata.return_value = {'path':str(self.input), 'sha256':worker.input_digest(self.input),
            'module':self.input.name, 'base':'0x140000000'}
        options = SimpleNamespace(ida='mock-ida.exe', assist=None, timeout=1, startup_timeout=1)
        self.manager = worker.ManagedBridge(options, lambda *_:self.bridge)
        self.addCleanup(self.manager.close)
        self.spawn = self.enterContext(patch.object(worker.subprocess, 'Popen', return_value=self.process))
        self.enterContext(patch.object(worker, 'find_ida', return_value='mock-ida.exe'))
        self.arguments = {'input_path':str(self.input), 'preferred_session_id':'rea-owned-test', 'mode':'force_headless'}

    def test_selects_own_process_and_private_input_without_adopting_gui(self):
        result = self.manager.open(self.arguments)
        self.assertTrue(result['success'])
        self.assertEqual(self.bridge.target, 'owned-database')
        command = self.spawn.call_args.args[0]
        self.assertEqual(command[-1], str(self.input))
        self.assertIn('-A', command)
        database = Path(next(arg[2:] for arg in command if arg.startswith('-o')))
        self.assertEqual(database.parent, self.input.parent)
        self.assertNotEqual(database, self.input)
        self.assertEqual(self.manager.inventory()['sessions'][0]['pid'],456)
        self.assertTrue(self.manager.inventory()['sessions'][0]['owned'])
        self.manager.dispatch('idb_close', {'database':'rea-owned-test','save':False})
        self.process.terminate.assert_called_once()
        self.assertEqual(self.manager.inventory(), {'sessions':[]})
        self.assertEqual(self.input.read_bytes(),b'owned sample bytes')

    def test_foreign_close_and_save_are_refused(self):
        self.manager.open(self.arguments)
        for arguments in ({'database':'another-session','save':False}, {'database':'rea-owned-test','save':True}):
            with self.assertRaises(ValueError):
                self.manager.dispatch('idb_close',arguments)
        self.process.terminate.assert_not_called()

    def test_exited_owned_process_can_still_be_released(self):
        self.manager.open(self.arguments)
        self.process.poll.return_value = 0
        closed = self.manager.dispatch('idb_close',{'database':'rea-owned-test','save':False})
        self.assertTrue(closed['success'])
        self.assertFalse(closed['saved'])
        self.assertEqual(self.manager.inventory(),{'sessions':[]})

    def test_wrong_owned_input_hash_rejects_open_and_releases_process(self):
        self.bridge.tool.side_effect = lambda *_:json.dumps({'pid':456,'input':str(self.input),'sha256':'0'*64,'ready':True})
        result = self.manager.open(self.arguments)
        self.assertIn('hash',result['error'])
        self.process.terminate.assert_called_once()
        self.assertEqual(self.manager.inventory(),{'sessions':[]})

    def test_early_process_exit_is_not_a_successful_open(self):
        self.process.poll.return_value = 1
        self.assertIn('exited',self.manager.open(self.arguments)['error'])
        self.assertEqual(self.manager.inventory(),{'sessions':[]})

    def test_waits_for_first_mesh_endpoint_without_launching_another_ida(self):
        factory = Mock(side_effect=[RuntimeError('Mesh MCP has no initialized endpoint'),self.bridge])
        self.manager.bridge_factory = factory
        with patch.object(worker.time,'sleep'):
            self.assertTrue(self.manager.open(self.arguments)['success'])
        self.assertEqual(factory.call_count,2)
        self.spawn.assert_called_once()

    def test_startup_timeout_releases_only_the_created_worker(self):
        self.manager.options.startup_timeout = 0.01
        self.bridge.payload.return_value = '[]'
        with patch.object(worker.time,'sleep'):
            result = self.manager.open(self.arguments)
        self.assertIn('startup',result['error'])
        self.process.terminate.assert_called_once()
        self.assertEqual(self.manager.inventory(),{'sessions':[]})

    def test_skipped_plugin_on_exit_reports_reason_without_copying_log(self):
        def exit_with_banner(command, **kwargs):
            log = Path(next(arg[2:] for arg in command if arg.startswith('-L')))
            log.write_bytes(b'IDA Assist: Skipping initialization in batch mode\r\nprivate details')
            self.process.poll.return_value = 1
            return self.process
        self.spawn.side_effect = exit_with_banner
        result = self.manager.open(self.arguments)
        self.assertIn('batch mode', result['error'])
        self.assertNotIn('private details', result['error'])
        self.assertEqual(self.manager.inventory(), {'sessions': []})

    def test_modern_health_and_read_result_shapes(self):
        self.manager.open(self.arguments)
        health = self.manager.dispatch('server_health',{'database':'rea-owned-test'})
        self.assertEqual(health['input_sha256'],worker.input_digest(self.input))
        self.assertTrue(health['auto_analysis_ready'])
        self.bridge.dispatch.return_value = {'addr':'0x1000','ok':True,'pseudocode':'return 42;','lines':1}
        result = self.manager.dispatch('decompile',{'database':'rea-owned-test','addr':'0x1000'})
        self.assertEqual(result,{'code':'return 42;','cursor':{'done':True},'line_count':1})
        self.bridge.dispatch.return_value = {'asm':{'name':'f','start_ea':'0x1000','lines':'f (IDA @ 0x1000):\n1000  ret'},'cursor':{'done':True}}
        result = self.manager.dispatch('disasm',{'database':'rea-owned-test','addr':'0x1000'})
        self.assertEqual(result['asm']['lines'],[{'address':'0x1000','instruction':'ret'}])

    def test_failed_release_retains_the_process_and_session_for_retry(self):
        self.manager.open(self.arguments)
        self.process.wait.side_effect = OSError('controlled wait failure')
        with self.assertRaisesRegex(RuntimeError,'cleanup failed'):
            self.manager.close()
        self.assertIs(self.manager.process,self.process)
        self.assertEqual(self.manager.session['session_id'],'rea-owned-test')
        self.process.wait.side_effect = None
        self.manager.close()
        self.assertEqual(self.manager.inventory(),{'sessions':[]})

    def test_health_reports_new_analysis_work_as_busy(self):
        self.manager.open(self.arguments)
        self.bridge.tool.side_effect = lambda *_:json.dumps({'pid':456,'ready':False})
        self.assertEqual(self.manager.dispatch('server_health',{'database':'rea-owned-test'}),
            {'status':'busy','busy_tool':'auto_analysis'})


if __name__ == '__main__':
    unittest.main()
