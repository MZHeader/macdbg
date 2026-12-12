"""Per-process evidence, portable locations and immutable export snapshots."""
from collections import Counter
from datetime import datetime, timezone
import hashlib
import html
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import threading
import uuid

from . import state


def now():
    return datetime.now(timezone.utc).isoformat()


def save_json(path, value):
    with tempfile.NamedTemporaryFile('w', dir=path.parent, delete=False) as tmp:
        try:
            json.dump(value, tmp, indent=2)
            tmp.write('\n')
            tmp.close()
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def location(dbg, address):
    resolved = dbg.target.ResolveLoadAddress(address)
    module = resolved.GetModule()
    if not module.IsValid() or not module.GetUUIDString():
        raise ValueError('Choose an address in an image with a UUID')
    base = module.GetObjectFileHeaderAddress().GetFileAddress()
    file_address = resolved.GetFileAddress()
    if not 0 <= base <= file_address < (1 << 64) - 1:
        raise ValueError('Address has no stable module offset')
    return {'module': module.GetFileSpec().GetFilename(), 'uuid': module.GetUUIDString(),
            'offset': hex(file_address - base), 'unslid': hex(file_address), 'address': hex(address)}


def resolve_location(dbg, item):
    modules = [m for m in dbg.target.module_iter() if m.GetUUIDString() == item['uuid']]
    if not item['uuid'] or len(modules) != 1:
        raise ValueError('Recorded image is missing or ambiguous')
    module = modules[0]
    base = module.GetObjectFileHeaderAddress().GetFileAddress()
    addr = module.ResolveFileAddress(base + int(item['offset'], 16)).GetLoadAddress(dbg.target)
    if addr == (1 << 64) - 1 or location(dbg, addr)['uuid'] != item['uuid']:
        raise ValueError('Recorded location is unavailable')
    return addr


def migrate_notes(dbg):
    # Older versions saved absolute addresses for non-ASLR launches. Migrate
    # only addresses that resolve in the main image of the same sample.
    if dbg._attached:
        return
    for kind, legacy in [('comment', dbg.state.comments), ('bookmark', dbg.state.bookmarks)]:
        for address, text in list(legacy.items()):
            try:
                item = location(dbg, address)
            except ValueError:
                continue
            if item['uuid'] != dbg._image_uuid:
                continue
            key = '{kind}:{uuid}:{offset}'.format(kind=kind, **item)
            item.pop('address')
            dbg.state.annotations.setdefault(key, dict(item, kind=kind, text=text))
            del legacy[address]


def notes(dbg):
    rows = []
    modules = {m.GetUUIDString(): m for m in dbg.target.module_iter()}
    for entry in dbg.state.annotations.values():
        row = dict(entry, address=None)
        module = modules.get(entry['uuid'])
        if module:
            base = module.GetObjectFileHeaderAddress().GetFileAddress()
            addr = module.ResolveFileAddress(base + int(entry['offset'], 16)).GetLoadAddress(dbg.target)
            if addr != (1 << 64) - 1:
                row['address'] = hex(addr)
        rows.append(row)
    return {'schema': 'macdbg.notes.v1', 'sha256': dbg.state.sha256, 'notes': rows}


def annotate(dbg, kind='comment', address=None, text='', document=None):
    if document is None:
        document = {'schema': 'macdbg.notes.v1', 'sha256': dbg.state.sha256,
                    'notes': [dict(location(dbg, address), kind=kind, text=text)]}
    if (not isinstance(document, dict) or document.get('schema') != 'macdbg.notes.v1'
            or document.get('sha256') != dbg.state.sha256 or not isinstance(document.get('notes'), list)
            or len(document['notes']) > 10000):
        raise ValueError('Use a notes document for the current sample')
    updated = dbg.state.annotations.copy()
    for entry in document['notes']:
        kind, text = entry['kind'], entry['text']
        if kind not in ('comment', 'bookmark') or not isinstance(text, str) or len(text) > 8192:
            raise ValueError('Invalid note')
        item = location(dbg, resolve_location(dbg, entry))
        item.pop('address')
        key = '{kind}:{uuid}:{offset}'.format(kind=kind, **item)
        if text.strip():
            updated[key] = dict(item, kind=kind, text=text.strip())
        else:
            updated.pop(key, None)
    old = dbg.state.annotations
    dbg.state.annotations = updated
    try:
        if not dbg.state.save():
            raise RuntimeError('Could not save notes')
    except Exception:
        dbg.state.annotations = old
        raise
    document = notes(dbg)
    if dbg.run:
        save_json(dbg.run.directory / 'analyst-notes.json', document)
    return document


def root():
    return Path(state.STATE_DIR) / 'runs'


class Run:
    def __init__(self, dbg, launch, previous=None):
        self.id = uuid.uuid4().hex
        self.directory = root() / self.id
        self.directory.mkdir(mode=0o700, parents=True)
        self.artifacts = self.directory / 'artifacts'
        self.artifacts.mkdir(mode=0o700)
        self.lock = threading.Lock()
        self.error = None
        self.info = {'schema': 'macdbg.run.v1', 'id': self.id, 'started': now(),
                     'pid': dbg.process.GetProcessID(), 'previous_run': previous,
                     'parent_run': getattr(dbg, 'parent_run', None),
                     'binary': dbg.state.binary_path, 'sha256': dbg.state.sha256,
                     'hash_source': 'on-disk executable at attach' if dbg._attached else 'on-disk executable at launch',
                     'attached': dbg._attached, 'launch': launch,
                     'coverage': ['API entries describe attempts. Return capture is optional.',
                                  'Console contains output received by the debugger.',
                                  'Network simulation does not isolate the process.']}
        (self.directory / 'console.log').touch(mode=0o600)
        self.update(dbg)

    def update(self, dbg, **changes):
        self.info.update(changes)
        if self.error:
            self.info['console_error'] = self.error
        from lldb import eStateStopped
        if dbg.process and dbg.process.IsValid() and dbg.process.GetState() == eStateStopped:
            save_json(self.directory / 'modules.json', dbg.instruction_trace.modules())
            save_json(self.directory / 'analyst-notes.json', notes(dbg))
        save_json(self.directory / 'sample.json', self.info)

    def console(self, text, *, stream=False):
        with self.lock:
            try:
                with (self.directory / 'console.log').open('a', encoding='utf-8', errors='replace') as output:
                    output.write(text)
                    if not stream and not text.endswith('\n'):
                        output.write('\n')
            except OSError as error:
                self.error = str(error)


def read_run(identity):
    if not re.fullmatch('[0-9a-f]{32}', identity):
        raise ValueError('Invalid run ID')
    directory = root() / identity
    if directory.is_symlink() or (directory / 'sample.json').is_symlink():
        raise ValueError('Invalid run directory')
    info = json.loads((directory / 'sample.json').read_text())
    if info['id'] != identity:
        raise ValueError('Run identity mismatch')
    return directory, info


def runs():
    result = []
    for path in root().glob('*/sample.json'):
        try:
            _, row = read_run(path.parent.name)
            result.append({k: row[k] for k in ('id', 'started', 'binary', 'pid', 'sha256')})
        except (ValueError, KeyError, OSError, TypeError):
            continue
    return sorted(result, key=lambda row: row['started'], reverse=True)


def segments(directory, prefix):
    return sorted((p for p in directory.glob(prefix + '-*.jsonl') if not p.is_symlink() and p.is_file()),
                  key=lambda path: path.stat().st_mtime_ns)


def export(identity):
    directory, info = read_run(identity)
    destination = Path(state.STATE_DIR) / 'exports'
    destination.mkdir(mode=0o700, exist_ok=True)
    staging = Path(tempfile.mkdtemp(dir=destination, prefix='.partial-'))
    try:
        for name in ('sample.json', 'analyst-notes.json', 'modules.json', 'console.log'):
            source = directory / name
            if source.is_file() and not source.is_symlink():
                shutil.copyfile(source, staging / name)
        for prefix, name in [('events', 'activity.jsonl'), ('trace', 'api-trace.jsonl')]:
            with (staging / name).open('wb') as out:
                for path in segments(directory, prefix):
                    with path.open('rb') as stream:
                        shutil.copyfileobj(stream, out)
        artifacts = directory / 'artifacts'
        (staging / 'artifacts').mkdir(mode=0o700)
        if not artifacts.is_symlink():
            for path in artifacts.iterdir():
                if not path.is_symlink() and path.is_file():
                    shutil.copyfile(path, staging / 'artifacts' / path.name)
        summary = Counter()
        for name in ('api-trace.jsonl', 'activity.jsonl'):
            with (staging / name).open() as stream:
                for line in stream:
                    event = json.loads(line)
                    summary['{} · {}'.format(event['category'], event.get('outcome') or event.get('phase','event'))] += 1
        files = [{'path': str(p.relative_to(staging)), 'bytes': p.stat().st_size,
                  'sha256': state.sha256_of(p)} for p in sorted(staging.rglob('*')) if p.is_file()]

        # No active content or clickable paths derived from target data.
        report = '<!doctype html><meta charset="utf-8"><title>macdbg investigation</title>' \
                 '<style>body{font:15px system-ui;margin:3em;max-width:90ch}pre{white-space:pre-wrap;overflow-wrap:anywhere}</style>'
        for title, value in [('Investigation', info), ('Recorded observations', summary), ('Evidence', files)]:
            report += '<h2>' + title + '</h2><pre>' + html.escape(json.dumps(value, indent=2)) + '</pre>'
        (staging / 'report.html').write_text(report)
        report_path = staging / 'report.html'
        files.append({'path': report_path.name, 'bytes': report_path.stat().st_size, 'sha256': state.sha256_of(report_path)})
        save_json(staging / 'manifest.json', {'schema': 'macdbg.export.v1', 'run': identity,
                                              'exported': now(), 'files': files, 'observations':summary})
        final = destination / (identity + '-' + uuid.uuid4().hex[:10])
        staging.rename(final)
        return {'path': str(final), 'files': len(files), 'id': identity}
    except BaseException:
        shutil.rmtree(staging)
        raise


def observations(directory):
    result = Counter()
    for prefix in ('trace', 'events'):
        for path in segments(directory, prefix):
            with path.open() as stream:
                for line in stream:
                    row = json.loads(line)
                    category = row['category']
                    if category in ('STOP', 'RUN'):
                        continue
                    outcome = row.get('outcome') or row.get('phase', 'entry' if prefix == 'trace' else 'event')
                    if row.get('simulation') or row['call'] == 'Local simulated response':
                        outcome = 'Simulated'
                    subject = row.get('subject') or row.get('command') or row.get('entry_call') or row['call']
                    if category == 'MEMORY' and 'region' in row:
                        region = row['region']
                        subject += ' {} {} bytes {}'.format(region.get('name') or 'anonymous', region['size'],
                                                            row.get('sha256', ''))
                    if category == 'EDIT':
                        subject += ' ' + str(row.get('register') or row.get('address') or '')
                    if row.get('phase') == 'entry' and row.get('http_requests'):
                        for request in row['http_requests']:
                            url = request.get('url')
                            if url:
                                result[('HTTP', outcome, request.get('method','')+' '+url)] += 1
                    if row.get('host'):
                        subject += ' ' + row['host'] + row.get('path', '')
                    if 'return_value' in row:
                        subject += ' → ' + str(row['return_value'])
                    result[(category, outcome, subject)] += 1
    return result


def compare(left, right, offset=0):
    a, b = read_run(left), read_run(right)
    old, new = observations(a[0]), observations(b[0])
    keys = sorted(k for k in old.keys() | new.keys() if old[k] != new[k])
    offset = max(0, int(offset))
    return {'same_sample': bool(a[1]['sha256'] and a[1]['sha256'] == b[1]['sha256']),
            'baseline_count': sum(old.values()), 'comparison_count': sum(new.values()),
            'total': len(keys), 'offset': offset,
            'changes': [dict(category=k[0], outcome=k[1], subject=k[2], before=old[k], after=new[k])
                        for k in keys[offset:offset+200]]}


def record_exit(dbg, tracer, *, during_launch=False):
    """Save the observed outcome even when launch ended before event delivery."""
    process = dbg.process
    if not process or not process.IsValid():
        return {'text': 'process exited.'}
    code, description = process.GetExitStatus(), process.GetExitDescription() or ''
    suffix = ' ({})'.format(description) if description else ''
    text = 'process exited with code {}{}.'.format(code, suffix)
    run = dbg.run
    result = {'code': code, 'description': description, 'text': text}
    if not run or run.info['pid'] != process.GetProcessID():
        return result
    if 'exited_before_entry' not in run.info:
        early = bool((during_launch and dbg.launch_stop == 'entry') or dbg.entry_plan.bp
                     or (dbg.exit_watch.hit or {}).get('before_entry'))
        run.info.update(ended=now(), exit_code=code, exit_description=description, exited_before_entry=early)
        try:
            dbg.record_event('RUN', text, exit_code=code, exited_before_entry=early)
            checkpoint(dbg, tracer)
        except OSError as error:
            # Disk failures must not prevent delivery of the terminal event.
            run.error = str(error)
    result.update(run_id=run.id, exited_before_entry=run.info.get('exited_before_entry', False))
    return result


def checkpoint(dbg, tracer):
    if dbg.run:
        from lldb import eStateExited
        changes = {'tracing': tracer.enabled, 'trace_hooks': tracer.hooks,
                   'capture_returns': tracer.capture_returns,
                   'pause_on_query': tracer.pause_on_query,
                   'exit_watch': dbg.exit_watch.status(),
                   'simulation_active': dbg.offline_network.enabled,
                   'memory_monitor': dbg.memory_analysis.enabled,
                   'last_scan': {k:v for k,v in dbg.last_scan.items() if k != 'hits'},
                   'instruction_recording_error': dbg.instruction_trace.error,
                   'exec_interception': bool(dbg.exec_bp_ids), 'fork_policy': dbg.fork_mode,
                   'updated': now()}
        if dbg.process.GetState() == eStateExited:
            changes['exit_code'] = dbg.process.GetExitStatus()
        dbg.run.update(dbg, **changes)


def command(dbg, tracer, operation, **args):
    if operation == 'list':
        return {'runs': runs()}
    if operation == 'compare':
        return compare(args['left'], args['right'], args.get('offset', 0))
    if operation == 'export':
        identity = args.get('id') or (dbg.run and dbg.run.id)
        if args.get('run_id') and 'id' not in args and args['run_id'] != identity:
            raise ValueError('That run is no longer current')
        if not identity:
            raise ValueError('No run selected')
        if dbg.run and identity == dbg.run.id:
            checkpoint(dbg, tracer)
            with dbg.run.lock:
                return export(identity)
        return export(identity)
    if not dbg.run or not dbg.state:
        raise ValueError('Open or attach to a target first')
    if args.get('run_id', dbg.run.id) != dbg.run.id:
        raise ValueError('Stale request from a previous run')
    if operation == 'notes':
        return notes(dbg)
    if operation == 'notes_export':
        path = dbg.run.artifacts / ('notes-' + uuid.uuid4().hex + '.json')
        save_json(path, notes(dbg))
        return {'path': str(path)}
    import lldb
    if dbg.process.GetState() != lldb.eStateStopped:
        raise ValueError('Pause the target first')
    if operation == 'notes_import':
        if not dbg.state.sha256:
            raise ValueError('Cannot verify notes without an executable hash')
        path = Path(args['path']).expanduser()
        if not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
            raise ValueError('Select a notes file up to 4 MiB')
        return annotate(dbg, document=json.loads(path.read_text()))
    if operation == 'location':
        return location(dbg, int(str(args['address']), 0))
    if operation == 'annotate':
        return annotate(dbg, args['kind'], int(str(args['address']), 0), args['text'])
    if operation == 'history_address':
        trace = dbg.instruction_trace
        if (trace.path != args['path'] or not dbg.state.sha256
                or trace.metadata.get('sha256') != dbg.state.sha256):
            raise ValueError('Recording does not match this sample')
        row = trace.read(args['index'])
        if not row.get('location'):
            raise ValueError('No verified module location for this record')
        address = resolve_location(dbg, row['location'])
        if not row.get('bytes') or dbg.read_memory(address, 4).hex() != row['bytes']:
            raise ValueError('Recorded instruction differs from live memory')
        return location(dbg, address)
    raise ValueError('Unknown investigation operation')
