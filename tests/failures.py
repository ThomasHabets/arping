#!/usr/bin/env python3
"""Exercise failures and argument validation in the tests/run namespaces."""

import os
from pathlib import Path
import pty
import shlex
import select
import signal
import subprocess
import tempfile
import time


def check_failure(library, fault, options, after=0, status=1, output=''):
    sender = ([] if os.environ.get('ARPING_ROOTLESS') == 'yes'
              else ['ip', 'netns', 'exec', 'arping_test0'])
    result = subprocess.run(
        sender + ['env', f'LD_PRELOAD={library}', f'ARPING_TEST_FAIL={fault}',
                  f'ARPING_TEST_FAIL_AFTER={after}', './src/arping', '-Z',
                  '-i', 'veth0', '-W', '0.01', '-c', '2'] + options,
        capture_output=True, text=True, timeout=5)
    expected = f'injected {fault} failure'
    statistics = (f'{after} packets transmitted, 0 packets received'
                  if fault.startswith('libnet_') else output)
    fatal_clock = (fault == 'wall-clock'
                   or (fault.startswith('clock') and (fault != 'clock-fallback'
                                                       or after > 0)))
    clock_error = ('gettimeofday():' if fault == 'wall-clock'
                   or (fault == 'clock' and after == 0)
                   else 'clock_gettime():')
    if (result.returncode != status or expected not in result.stderr
            or statistics not in result.stdout
            or ('-q' in options and result.stdout)
            or (fatal_clock and ('statistics' in result.stdout
                                 or clock_error not in result.stderr))):
        raise AssertionError(
            f'{fault}, {options}, after={after}: exit {result.returncode}; '
            f'output {result.stdout!r}; stderr {result.stderr!r}')
    print(f'PASS: {fault}, {options}, after={after}')
    return result.stdout


def check_group(value, status):
    sender = ([] if os.environ.get('ARPING_ROOTLESS') == 'yes'
              else ['ip', 'netns', 'exec', 'arping_test0'])
    result = subprocess.run(
        sender + ['./src/arping', '-Z', '-i', 'veth0', '-P', '-c', '0',
                  '-g', value, '192.0.2.102'],
        capture_output=True, text=True, timeout=5)
    if (result.returncode != status or (status and not result.stderr)
            or (not status and '0 packets transmitted' not in result.stdout)):
        raise AssertionError(
            f'group {value}: exit {result.returncode}, want {status}; '
            f'output {result.stdout!r}; stderr {result.stderr!r}')
    print(f'PASS: group {value}, exit={status}')


def check_sandboxed_device_output(path, options, status):
    sender = ([] if os.environ.get('ARPING_ROOTLESS') == 'yes'
              else ['ip', 'netns', 'exec', 'arping_test0'])
    with open(path, 'wb') as device:
        result = subprocess.run(
            sender + ['./src/arping', '-z', '-i', 'veth0', '-P', '-c', '1',
                      '-W', '0'] + options + ['192.0.2.102'],
            stdout=device, stderr=subprocess.PIPE, text=True, timeout=5)
    if result.returncode != status:
        raise AssertionError(
            f'seccomp with stdout {path}, {options}: exit {result.returncode}, '
            f'want {status}; stderr {result.stderr!r}')
    print(f'PASS: seccomp with stdout {path}, {options}')


def check_resolver(library, options, status, stdout='', stderr=''):
    sender = ([] if os.environ.get('ARPING_ROOTLESS') == 'yes'
              else ['ip', 'netns', 'exec', 'arping_test0'])
    result = subprocess.run(
        sender + ['env', f'LD_PRELOAD={library}', 'ARPING_TEST_FAIL=resolver',
                  './src/arping', '-Z', '-i', 'veth0', '-c', '1', '-W', '0']
        + options, capture_output=True, text=True, timeout=30)
    if (result.returncode != status or not result.stdout.startswith(stdout)
            or stderr not in result.stderr
            or 'privileged' in result.stderr):
        raise AssertionError(
            f'resolver, {options}: exit {result.returncode}, want {status}; '
            f'output {result.stdout!r}; stderr {result.stderr!r}')
    print(f'PASS: resolver, {options}')


def check_capture_time(library, options, timestamp_type='host', sandbox='-Z'):
    sender = ([] if os.environ.get('ARPING_ROOTLESS') == 'yes'
              else ['ip', 'netns', 'exec', 'arping_test0'])
    result = subprocess.run(
        sender + ['env', f'LD_PRELOAD={library}', 'ARPING_TEST_FAIL=capture-time',
                  './src/arping', sandbox, '-i', 'veth0', '-m', timestamp_type,
                  '-c', '2', '-W', '0.01', '-w', '1'] + options,
        capture_output=True, text=True, timeout=5)
    # The capture and send timestamps are fixed, while callbacks are delayed.
    # Check both per-reply output and statistics, including microsecond scaling.
    expected = 'rtt min/avg/max/std-dev = 1234.567/1234.567/1234.567/0.000 ms'
    if (result.returncode or expected not in result.stdout
            or result.stdout.count('time=1.235 sec') != 2
            or '2 packets transmitted, 2 packets received' not in result.stdout):
        raise AssertionError(
            f'capture timestamps, {timestamp_type}, {sandbox}, {options}: '
            f'exit {result.returncode}; output {result.stdout!r}; '
            f'stderr {result.stderr!r}')
    print(f'PASS: capture timestamps, {timestamp_type}, {sandbox}, {options}')


def check_unsynchronized_type(timestamp_type):
    sender = ([] if os.environ.get('ARPING_ROOTLESS') == 'yes'
              else ['ip', 'netns', 'exec', 'arping_test0'])
    result = subprocess.run(
        sender + ['./src/arping', '-Z', '-i', 'veth0', '-m', timestamp_type,
                  '-P', '-c', '0', '192.0.2.102'],
        capture_output=True, text=True, timeout=5)
    # Older libpcap versions might not know these names at all.
    if (result.returncode != 1
            or not any(message in result.stderr for message in
                       ('not synchronized', 'Unknown timestamp type'))):
        raise AssertionError(
            f'unsynchronized type {timestamp_type}: exit {result.returncode}; '
            f'stderr {result.stderr!r}')
    print(f'PASS: reject unsynchronized timestamp type {timestamp_type}')


def check_interrupt(library, options, sandbox):
    sender = ([] if os.environ.get('ARPING_ROOTLESS') == 'yes'
              else ['ip', 'netns', 'exec', 'arping_test0'])
    read_fd, write_fd = os.pipe()
    # The first packet wait consumes our outgoing probe on Linux. Interrupt
    # the next wait, when select would otherwise sleep on an empty capture fd.
    after = 0 if '-P' in options else 1
    process = subprocess.Popen(
        sender + ['env', f'LD_PRELOAD={library}', 'ARPING_TEST_FAIL=wait-sigint',
                  f'ARPING_TEST_FAIL_AFTER={after}',
                  'ARPING_TEST_INTERRUPT_FD=0', './src/arping', sandbox,
                  '-i', 'veth0', '-c', '1', '-W', '10'] + options,
        stdin=read_fd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    os.close(read_fd)
    stderr = b''
    try:
        deadline = time.monotonic() + 3
        while b'injected wait-sigint failure' not in stderr:
            wait = deadline - time.monotonic()
            if wait <= 0 or not select.select([process.stderr], [], [], wait)[0]:
                raise AssertionError('interrupt hook did not become ready')
            chunk = os.read(process.stderr.fileno(), 4096)
            if not chunk:
                raise AssertionError(f'interrupt hook exited early: {stderr!r}')
            stderr += chunk
        os.kill(process.pid, signal.SIGINT)
        os.write(write_fd, b'1')
        stdout, remaining_stderr = process.communicate(timeout=2)
        stderr += remaining_stderr
        expected_status = 0 if '-P' in options else 1
        if (process.returncode != expected_status or b'Timeout' in stdout
                or ('-q' in options and stdout)
                or ('-q' not in options
                    and b'1 packets transmitted, 0 packets received' not in stdout)):
            raise AssertionError(
                f'interrupt, {sandbox}, {options}: exit {process.returncode}; '
                f'output {stdout!r}; stderr {stderr!r}')
        print(f'PASS: interrupt before wait, {sandbox}, {options}')
    finally:
        os.close(write_fd)
        if process.poll() is None:
            process.kill()
        process.communicate()


def check_inherited_descriptors():
    sender = ([] if os.environ.get('ARPING_ROOTLESS') == 'yes'
              else ['ip', 'netns', 'exec', 'arping_test0'])
    command = sender + ['./src/arping', '-Z', '-i', 'veth0', '-c', '1',
                        '-W', '10', '192.0.2.102']
    # A directory left open by the invoker would lead out of the chroot.
    # arping must not keep what it inherits beyond the standard descriptors:
    # the pipe has to report end of file while arping is still running.
    read_fd, write_fd = os.pipe()
    process = subprocess.Popen(command, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, pass_fds=(write_fd,))
    os.close(write_fd)
    try:
        closed = select.select([read_fd], [], [], 3)[0]
        time.sleep(0.1)
        if not closed or process.poll() is not None:
            raise AssertionError('inherited descriptor was not closed')
        print('PASS: inherited descriptors are closed')
    finally:
        os.close(read_fd)
        process.kill()
        process.communicate()
    # The standard descriptors stay open, so they must not be directories.
    directory = os.open('/', os.O_RDONLY)
    try:
        result = subprocess.run(command, stdin=directory, capture_output=True,
                                text=True, timeout=5)
    finally:
        os.close(directory)
    if (result.returncode != 1 or result.stdout
            or 'file descriptor 0 is a directory' not in result.stderr):
        raise AssertionError(
            f'directory as stdin: exit {result.returncode}; '
            f'output {result.stdout!r}; stderr {result.stderr!r}')
    print('PASS: directory as stdin is rejected')


def check_duplicate_address():
    sender = ([] if os.environ.get('ARPING_ROOTLESS') == 'yes'
              else ['ip', 'netns', 'exec', 'arping_test0'])
    command = sender + ['./src/arping', '-Z', '-i', 'veth0', '-d',
                        '-c', '1', '-W', '0.05']
    subprocess.run(sender + ['ip', 'addr', 'del', '192.0.2.100/24',
                              'dev', 'veth0'], check=True)
    try:
        for options in ([], ['-0'], ['-S', '192.0.2.100'],
                        ['-q', '-S', '192.0.2.100']):
            result = subprocess.run(command + options, capture_output=True,
                                    text=True, timeout=5)
            if (result.returncode != 1 or result.stdout
                    or 'IPv4 address for duplicate detection' not in result.stderr):
                raise AssertionError(
                    f'duplicate address lookup, {options}: exit {result.returncode}; '
                    f'output {result.stdout!r}; stderr {result.stderr!r}')
            print(f'PASS: duplicate detection rejects an unknown address, {options}')
        # An explicit destination still works without an interface IPv4 address.
        result = subprocess.run(command + ['-S', '192.0.2.100', '192.0.2.101'],
                                capture_output=True, text=True, timeout=5)
        if (result.returncode or not result.stdout.startswith('ARPING 192.0.2.101\n')
                or '1 packets transmitted, 1 packets received' not in result.stdout):
            raise AssertionError(
                f'explicit duplicate address: exit {result.returncode}; '
                f'output {result.stdout!r}; stderr {result.stderr!r}')
        print('PASS: explicit duplicate target on an unnumbered interface')
    finally:
        subprocess.run(sender + ['ip', 'addr', 'add', '192.0.2.100/24',
                                  'dev', 'veth0'], check=True)
    result = subprocess.run(command, capture_output=True, text=True, timeout=5)
    if (result.returncode or not result.stdout.startswith('ARPING 192.0.2.100\n')
            or '1 packets transmitted' not in result.stdout):
        raise AssertionError(
            f'default duplicate address: exit {result.returncode}; '
            f'output {result.stdout!r}; stderr {result.stderr!r}')
    print('PASS: default duplicate target with a valid interface IPv4 address')


def check_controlling_terminal():
    sender = ([] if os.environ.get('ARPING_ROOTLESS') == 'yes'
              else ['ip', 'netns', 'exec', 'arping_test0'])

    def terminal_of(pid):
        # tty_nr is the fifth field after the parenthesized command name.
        stat = Path(f'/proc/{pid}/stat').read_text()
        return int(stat.rsplit(')', 1)[1].split()[4])

    # Like an interactive shell: a session leader on its own terminal, with
    # arping as a job. Input pushed to that terminal (TIOCSTI) is run by the
    # shell, and only a process with that controlling terminal may push.
    shell, terminal = pty.fork()
    if shell == 0:
        os.execvp('sh', ['sh', '-c', '"$@" & echo "pid=$!"; wait', 'sh']
                  + sender + ['./src/arping', '-Z', '-i', 'veth0', '-c', '1',
                              '-W', '10', '192.0.2.102'])
    arping = None
    try:
        output = b''
        deadline = time.monotonic() + 3
        # The banner is printed after privileges are dropped.
        while b'pid=' not in output or b'ARPING 192.0.2.102\r\n' not in output:
            wait = deadline - time.monotonic()
            if wait <= 0 or not select.select([terminal], [], [], wait)[0]:
                raise AssertionError(f'arping did not start: {output!r}')
            output += os.read(terminal, 4096)
        arping = int(output.split(b'pid=', 1)[1].split()[0])
        if not terminal_of(shell) or terminal_of(arping):
            raise AssertionError(
                f'controlling terminal: shell {terminal_of(shell)}, '
                f'arping {terminal_of(arping)}, want nonzero and 0')
        print('PASS: controlling terminal is dropped')
    finally:
        for pid in (arping, shell):
            try:
                if pid:
                    os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        os.close(terminal)
        os.waitpid(shell, 0)


def main():
    with open('/dev/full', 'wb') as full:
        for option in ('-h', '--help'):
            result = subprocess.run(['./src/arping', option], stdout=full,
                                    stderr=subprocess.PIPE)
            if result.returncode != 1 or b'stdout' not in result.stderr:
                raise AssertionError(f'{option} with full stdout: {result}')

    with tempfile.TemporaryDirectory(prefix='arping-faults-') as directory:
        library = str(Path(directory) / 'faults.so')
        subprocess.run(
            shlex.split(os.environ.get('CC', 'cc'))
            + ['-Wall', '-Wextra', '-shared', '-fPIC', 'tests/faults.c',
               '-o', library, '-ldl'], check=True)
        ip = ['-P', '192.0.2.102']
        mac = ['-T', '192.0.2.102', 'ff:ff:ff:ff:ff:ff']
        cases = [
            ('libnet_write', ip),
            ('libnet_write', mac),
            ('libnet_build_arp', ip),
            ('libnet_build_icmpv4_echo', mac),
            ('libnet_build_ipv4', mac),
            ('libnet_build_ethernet', ip),
            ('libnet_build_ethernet', mac),
            ('libnet_build_802_1q', ['-V', '7'] + ip),
            ('libnet_build_802_1q', ['-V', '7'] + mac),
        ]
        for fault, options in cases:
            for after in (0, 1):
                check_failure(library, fault, options, after)
        check_failure(library, 'pselect', ['-d', '192.0.2.102'],
                      output='1 packets transmitted, 0 packets received')
        check_failure(library, 'pselect', ['-d', '-q', '192.0.2.102'])
        check_failure(library, 'pselect', ip,
                      output='1 packets transmitted, 0 packets received')
        check_failure(library, 'pselect-after-reply', ['-W', '0.1', '192.0.2.101'],
                      output='1 packets transmitted, 1 packets received')
        check_failure(library, 'pselect-eintr', ['-W', '0.1', '192.0.2.101'], status=0,
                      output='2 packets transmitted, 2 packets received')
        output = check_failure(library, 'pselect-eintr', ['-vv', '-W', '0.2'] + ip,
                               status=0, output='2 packets transmitted, 0 packets received')
        first, second = [float(line.split()[-1]) for line in output.splitlines()
                         if line.startswith('arping: sending packet at time ')]
        if second - first < 0.19:
            raise AssertionError(f'interrupted reply wait lasted only {second - first}s')
        for options in (['192.0.2.102'], ['-q', '192.0.2.102'],
                        ['-P', '192.0.2.102'], mac):
            for sandbox in ('-Z', '-z'):
                check_interrupt(library, options, sandbox)

        # Names are resolved without privileges, for every option taking one.
        resolved = 'ARPING 192.0.2.102\n'
        check_resolver(library, ['-P', 'test.invalid'], 0, resolved)
        check_resolver(library, ['-P', '-S', 'test.invalid', '192.0.2.102'], 0,
                       resolved)
        check_resolver(library, ['-T', 'test.invalid', '00:01:02:33:44:01'], 1,
                       'ARPING 00:01:02:33:44:01\n')
        check_resolver(library, ['-P', 'missing.invalid'], 1,
                       stderr="Can't resolve missing.invalid")

        for fault in ('pcap-fd', 'pcap-fd-limit'):
            check_failure(library, fault, ['-d', '192.0.2.102'],
                          output='1 packets transmitted, 0 packets received')
        check_failure(library, 'pcap-dispatch', ['-W', '0.1', '192.0.2.101'],
                      output='1 packets transmitted, 1 packets received')
        # -A rejects the unicast replies to our broadcast requests.
        rejected = ['-A', '-W', '0.05', '192.0.2.101']
        check_failure(library, 'reply-flood', rejected, output='Timeout\nTimeout\n')
        check_failure(library, 'reply-flood', ['-D', '-e'] + rejected,
                      output='\a.\a.\t100% packet loss')
        # A reply flood must not keep arping from sending or finishing.
        check_failure(library, 'reply-flood', ['-q', '192.0.2.101'], status=0)
        for options in (['192.0.2.101'],
                        ['-T', '192.0.2.101', '00:01:02:33:44:01']):
            check_failure(library, 'reply-flood', options, status=0,
                          output='2 packets transmitted, ')
        check_failure(library, 'clock', ['-P', '-vv', '192.0.2.102'])
        check_failure(library, 'clock', ip)
        check_failure(library, 'clock', mac)
        check_failure(library, 'clock', ['-w', '1'] + ip)
        check_failure(library, 'clock', ['-q'] + ip)
        check_failure(library, 'clock', ['192.0.2.102'], after=1)
        check_failure(library, 'clock', ['192.0.2.102'], after=2)
        check_failure(library, 'clock', ['-w', '1'] + ip, after=1)
        check_failure(library, 'clock', ['-w', '1'] + ip, after=3)
        check_failure(library, 'clock-on-reply', ['-W', '0.1', '192.0.2.101'])
        check_failure(library, 'clock-after-reply', ['-W', '0.1', '192.0.2.101'])
        check_failure(library, 'clock-fallback', ip, status=0,
                      output='2 packets transmitted, 0 packets received')
        unicast_mac = ['-W', '0.1', '-T', '192.0.2.101', '00:01:02:33:44:01']
        check_failure(library, 'clock-on-reply', unicast_mac)
        check_failure(library, 'clock-fallback', unicast_mac, status=0,
                      output='2 packets transmitted, 2 packets received')
        # A full transmit queue loses one probe, and the others are still sent.
        # Modes that succeed without a reply must not hide the unsent probe.
        for after in (0, 1):
            for options in (['-W', '0.1', '192.0.2.101'], unicast_mac):
                check_failure(library, 'write-enobufs', options, after, status=0,
                              output='1 packets transmitted, 1 packets received,'
                              '   0% unanswered (0 extra)')
            for options in (ip, ['-d', '192.0.2.102']):
                check_failure(library, 'write-enobufs', options, after,
                              output='1 packets transmitted, 0 packets received')
        # A late monotonic failure must not mix uptime with Unix time,
        # even when gettimeofday would succeed.
        check_failure(library, 'clock-fallback', ['-w', '1'] + ip, after=1)
        check_failure(library, 'clock-fallback', ['192.0.2.101'], after=1)
        check_failure(library, 'clock-fallback', unicast_mac, after=1)
        for options in (['192.0.2.101'], unicast_mac):
            for sandbox in ('-Z', '-z'):
                check_capture_time(library, options, sandbox=sandbox)
            # Unsupported synchronized types fall back to default capture
            # timestamps, which must still be used for RTT measurements.
            check_capture_time(library, options, timestamp_type='host_hiprec')
            check_failure(library, 'wall-clock', ['-m', 'host'] + options)
    for timestamp_type in ('adapter_unsynced', 'host_hiprec_unsynced'):
        check_unsynchronized_type(timestamp_type)
    for options in ([], ['-D'], ['-v']):
        check_sandboxed_device_output('/dev/null', options, 0)
        check_sandboxed_device_output('/dev/full', options, 1)
    check_duplicate_address()
    check_inherited_descriptors()
    check_controlling_terminal()
    # Values above 32-bit ULONG_MAX must not wrap into another group ID.
    for value in ('4294967296', '4294967297', '18446744073709551615'):
        check_group(value, 1)
    for value in ('0', '1', '2147483647'):
        check_group(value, 0)


if __name__ == '__main__':
    main()
