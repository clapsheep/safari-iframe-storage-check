import json
import os
import sys
import time
from pathlib import Path
from selenium import webdriver
from selenium.webdriver.remote.command import Command

mode, work, report = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
if mode == "macos":
    options = webdriver.SafariOptions()
    options.accept_insecure_certs = True
    driver = webdriver.Safari(options=options)
elif mode == "firefox":
    options = webdriver.FirefoxOptions()
    options.add_argument("-headless")
    options.accept_insecure_certs = True
    driver = webdriver.Firefox(options=options)
elif mode in ("chrome", "edge"):
    options = webdriver.ChromeOptions() if mode == "chrome" else webdriver.EdgeOptions()
    for arg in ("--headless=new", "--no-sandbox", "--disable-dev-shm-usage"):
        options.add_argument(arg)
    options.accept_insecure_certs = True
    driver = webdriver.Chrome(options=options) if mode == "chrome" else webdriver.Edge(options=options)
else:
    raise ValueError(mode)

try:
    print("Browser", driver.capabilities.get("browserName"), driver.capabilities.get("browserVersion"), flush=True)
    driver.set_page_load_timeout(30)
    original = driver.current_window_handle
    driver.get((work / "ready").read_text())
    opened, resumed = False, False
    for _ in range(150):
        if report.is_file():
            break
        if not opened and (work / "second-tab").is_file():
            # A native new-tab command creates independent sessionStorage, without an opener clone.
            driver.switch_to.new_window("tab")
            driver.get((work / "second-tab").read_text())
            opened = True
        if opened and not resumed and (work / "resume-tab").is_file():
            driver.switch_to.window(original)
            resumed = True
        time.sleep(1)
finally:
    driver.quit()
