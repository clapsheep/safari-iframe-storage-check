import json
import os
import sys
import time
from pathlib import Path
from selenium import webdriver
from selenium.webdriver.remote.command import Command

mode, work, report = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
if mode in ("macos", "ios"):
    options = webdriver.SafariOptions()
    options.accept_insecure_certs = True
    if mode == "ios":
        options.set_capability("platformName", "iOS")
        options.set_capability("safari:useSimulator", True)
        options.set_capability("safari:deviceUDID", os.environ["IOS_SIM_UDID"])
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
            try:
                driver.switch_to.new_window("tab")
            except Exception:
                # Some Safari configurations create a target browsing context through a user tap.
                driver.execute_script("const a=document.createElement('a');a.id='new-probe-tab';a.href=arguments[0];a.target='_blank';a.rel='noopener';a.textContent='Open second attempt';document.body.prepend(a);", (work / "second-tab").read_text())
                driver.find_element("id","new-probe-tab").click()
                for attempt in range(15):
                    other = [h for h in driver.window_handles if h != original]
                    if other:
                        driver.switch_to.window(other[-1])
                        break
                    time.sleep(1)
                else:
                    raise RuntimeError("Safari did not create a second tab")
                opened = True
                continue
            driver.get((work / "second-tab").read_text())
            opened = True
        if opened and not resumed and (work / "resume-tab").is_file():
            driver.switch_to.window(original)
            resumed = True
        time.sleep(1)
finally:
    driver.quit()
