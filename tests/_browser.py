"""Finds a Chromium-based browser for the tests of the dashboard."""
import glob
import shutil


def browser_path():
    found = next((path for name in ("google-chrome", "chromium", "chromium-browser", "chrome") if (path := shutil.which(name))), None)
    return found or next(iter(glob.glob("/opt/pw-browsers/chromium-*/chrome-linux*/chrome")), None)
