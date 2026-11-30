"""vpncmangle's observer of its configuration files."""

import logging
import time

from watchdog.events import FileSystemEvent, PatternMatchingEventHandler
from watchdog.observers import Observer
from watchdog.observers.api import BaseObserver

from . import config, helpers

logger = logging.getLogger("vpncmangle")


def observe() -> BaseObserver:
    """Create the observer for the translations and limits files."""

    class VpnmanglerHandler(PatternMatchingEventHandler):
        """Handler for the event monitoring."""

        def reload(self, event: FileSystemEvent) -> None:
            # A moved file is at its destination.
            path = event.dest_path or event.src_path
            logger.info("File %s: %s", event.event_type, path)
            # Wait to make sure the file is written
            time.sleep(0.1)
            helpers.load_config()

        # Not on_any_event: reading the file is an event too.
        on_created = on_modified = on_moved = on_deleted = reload

    observer: BaseObserver = Observer()
    observer.schedule(
        event_handler=VpnmanglerHandler(
            patterns=["**/*.json"], ignore_directories=True
        ),
        path=config.CONFIG_PATH.parent,
        recursive=False,
    )
    # Ends with the main thread.
    observer.daemon = True
    return observer
