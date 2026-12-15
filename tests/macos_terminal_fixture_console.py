"""Restricted SSH command fixture for the native macOS terminal test."""
import os
import sys


def main():
    value = ''
    print('Synthetic terminal fixture', flush=True)
    while True:
        print('fixture> ', end='', flush=True)
        line = sys.stdin.readline(4096)
        if not line:
            return
        command, _, argument = line.rstrip('\r\n').partition(' ')
        if command == 'echo':
            print('ECHO:' + argument)
        elif command == 'set':
            value = argument
        elif command == 'get':
            print('STATE:' + (value or '<empty>'))
        elif command == 'size':
            size = os.get_terminal_size(0)
            print('SIZE:%d %d' % (size.lines, size.columns))
        elif command == 'clipboard-probe':
            # Only a synthetic value reaches the test renderer.
            print('\x1b]52;c;U1lOVEhFVElD\x07\x1b]52;c;?\x07CLIPBOARD_PROBE_DONE')
        elif command == 'exit':
            return
        else:
            print('Unknown fixture command')


if __name__ == '__main__':
    main()
