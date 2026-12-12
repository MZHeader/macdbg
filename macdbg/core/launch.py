"""Explicit launch inputs. Only environment names belong in run metadata."""
import os
import re


def gui_arguments(argv):
    """Strip Finder's startup prefix only. AppKit options after the target
    belong to that executable, including their associated values.
    """
    while argv:
        if argv[0].startswith('-psn_'):
            argv = argv[1:]
        elif argv[0].startswith(('-NS', '-Apple')):
            argv = argv[2:] if len(argv) > 1 and argv[1] in ('YES', 'NO') else argv[1:]
        else:
            break
    return argv


def options(inherit=False, environment=None, cwd=None):
    if isinstance(environment, str):
        entries = {}
        for line in environment.splitlines():
            if not line.strip():
                continue
            name, sep, value = line.partition('=')
            if not sep:
                raise ValueError('Enter one NAME=value per line')
            entries[name] = value
        environment = entries
    if environment is None:
        environment = {}
    if not isinstance(environment, dict) or not isinstance(inherit, bool):
        raise ValueError('Invalid launch environment')
    for name, value in environment.items():
        if (not re.fullmatch('[A-Za-z_][A-Za-z0-9_]*', name)
                or not isinstance(value, str) or '\0' in value):
            raise ValueError('Use valid environment names and string values')
    directory = os.path.abspath(os.path.expanduser(cwd or os.getcwd()))
    if not os.path.isdir(directory) or not os.access(directory, os.X_OK):
        raise ValueError('Working directory unavailable')
    return {'inherit': inherit, 'environment': dict(environment), 'cwd': directory}


def variables(config):
    if config['inherit']:
        values = {k: v for k, v in os.environ.items()
                  if k not in ('PYTHONPATH', 'MACDBG_STATE_DIR', 'MACDBG_PARENT_RUN')}
    else:
        values = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LANG': 'en_US.UTF-8'}
    values.update(config['environment'])
    return ['{}={}'.format(k, v) for k, v in values.items()]
