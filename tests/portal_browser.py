"""Run a portal scenario in a private local Chromium session and a loopback test server."""
import os
import re
import shutil
import subprocess
import tempfile
import threading
from html import unescape
from pathlib import Path
from unittest.mock import patch

from src.techexpert import gui


def local_chromium():
    for name in ('chromium', 'google-chrome', 'chrome', 'msedge'):
        binary = shutil.which(name)
        if binary:
            return binary
    for folder in ('ProgramFiles', 'ProgramFiles(x86)', 'LOCALAPPDATA'):
        for app in ('Google/Chrome/Application/chrome.exe', 'Microsoft/Edge/Application/msedge.exe'):
            path = Path(os.environ.get(folder, '')) / app
            if path.is_file():
                return str(path)
    return None


BROWSER_RUNNER = r"""
<script nonce="__CSP_NONCE__">
(async () => {
  const q = selector => document.querySelector(selector);
  const tab = name => q('[data-portal="' + name + '"]');
  const shown = view => !q('[data-view="' + view + '"]').hidden;
  async function ready() {
    while (tab('sources').disabled) await new Promise(resolve => setTimeout(resolve, 20));
  }
  async function click(button) { button.click(); await ready(); }
  function check(condition, message) { if (!condition) throw new Error(message); }
  try {
    __PORTAL_STARTUP__
    __PORTAL_SCENARIO__
    document.body.dataset.portalTestResult = 'passed';
  } catch (error) {
    document.body.dataset.portalTestResult = 'failed ' + error.message;
  }
})();
</script>
"""


def run_portal_scenario(test, root, server, script, *, wait_for_startup=True):
    """Run async JavaScript against the supplied, not-yet-started GUI test server."""
    with server, tempfile.TemporaryDirectory(dir=root) as folder:
        chrome = local_chromium()
        if not chrome:
            test.skipTest('Chromium is required to exercise the portal DOM')
        scratch = Path(folder)
        page = scratch / 'scenario.html'
        startup = 'await ready();' if wait_for_startup else ''
        runner = BROWSER_RUNNER.replace('__PORTAL_STARTUP__', startup).replace('__PORTAL_SCENARIO__', script)
        page.write_text(gui.ASSET.read_text('utf-8').replace('</body>', runner + '</body>'), 'utf-8')
        with patch.object(gui, 'ASSET', page):
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                result = subprocess.run(
                    [chrome, '--headless', '--disable-gpu', '--disable-background-networking',
                     '--no-first-run', '--no-default-browser-check', '--disable-extensions',
                     f'--user-data-dir={scratch / "chrome"}', '--dump-dom', '--virtual-time-budget=15000',
                     server.url], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60, check=True,
                )
            finally:
                server.shutdown()
                thread.join()
    match = re.search(rb'<body\b[^>]*data-portal-test-result="([^"]+)"', result.stdout)
    test.assertIsNotNone(match, 'Chrome did not complete the portal scenario')
    test.assertEqual(unescape(match[1].decode('utf-8')), 'passed')
