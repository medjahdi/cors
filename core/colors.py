import sys

# Unified color palette: only white and red.
# Improve Windows support: try enabling ANSI via colorama if available.
machine = sys.platform
has_colorama = False
try:
    import colorama  # type: ignore
    # Enable ANSI colors on Windows terminals
    try:
        colorama.just_fix_windows_console()
    except Exception:
        colorama.init()
    has_colorama = True
except Exception:
    pass

colors = True
if machine.lower().startswith(('os', 'win', 'darwin', 'ios')) and not has_colorama:
    # Fallback to no-color if ANSI not supported
    colors = False

if not colors:
    # Keep visible symbols even without colors
    end = red = white = grey = green = yellow = ''
    run = '~'
    bad = '-'
    good = '+'
    info = '!'
    que = '?'
else:
    # Only use red and white; alias other colors to white to keep code changes minimal
    white = '\033[97m'
    red = '\033[91m'
    grey = white
    green = white
    yellow = white
    end = '\033[0m'
    back = '\033[7;91m'
    info = white + '[!]'+ end
    que = white + '[?]' + end
    bad = red + '[-]' + end
    good = white + '[+]' + end
    run = white + '[~]' + end
