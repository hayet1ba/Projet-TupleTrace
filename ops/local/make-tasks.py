"""Write disabled Windows Task Scheduler XML definitions. Does not register tasks."""
import argparse
from datetime import datetime
from pathlib import Path
from subprocess import list2cmdline
import xml.etree.ElementTree as ET


def definition(action, interval, script, config, start, user):
    def put(parent, tag, value=None):
        node = ET.SubElement(parent, tag)
        node.text = value
        return node

    task = ET.Element("Task", version="1.2", xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task")
    time = put(put(task, "Triggers"), "TimeTrigger")
    put(put(time, "Repetition"), "Interval", interval)
    put(time, "StartBoundary", start)
    principal = put(put(task, "Principals"), "Principal")
    principal.set("id", "Operator")
    put(principal, "UserId", user)
    put(principal, "LogonType", "InteractiveToken")
    put(principal, "RunLevel", "LeastPrivilege")
    settings = put(task, "Settings")
    put(settings, "MultipleInstancesPolicy", "IgnoreNew")
    put(settings, "ExecutionTimeLimit", "PT3M")
    put(settings, "Enabled", "false")
    actions = put(task, "Actions")
    actions.set("Context", "Operator")
    execute = put(actions, "Exec")
    put(execute, "Command", "powershell.exe")
    put(execute, "Arguments", list2cmdline(
        ["-NoProfile", "-NonInteractive", "-File", str(script), "-Action", action, "-Config", str(config)]))
    return ET.ElementTree(task)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--output", type=Path, required=True, help="New directory outside the repository")
    parser.add_argument("--user", required=True)
    parser.add_argument("--start", required=True,
                        help="ISO 8601 date/time with UTC offset, e.g. 2026-12-02T09:00:00+01:00")
    args = parser.parse_args()
    start = datetime.fromisoformat(args.start)
    if start.utcoffset() is None:
        parser.error("UTC offset required")
    script = Path(__file__).with_name("scheduled.ps1").resolve(strict=True)
    config = args.config.resolve(strict=True)
    output = args.output.resolve()
    repo = script.parents[2]
    if config.is_relative_to(repo) or output.is_relative_to(repo):
        parser.error("Use a configuration and output outside the repository")
    output.mkdir()
    for action, interval in (("Checkpoint", "PT5M"), ("Purge", "PT1M"), ("Health", "PT1M")):
        with (output / f"TupleTrace-{action}.xml").open("xb") as file:
            definition(action, interval, script, config, start.isoformat(), args.user).write(
                file, encoding="utf-16", xml_declaration=True)


if __name__ == "__main__":
    main()
