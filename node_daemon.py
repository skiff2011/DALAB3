from node.daemon import *  # noqa: F401,F403


if __name__ == "__main__":
    from node.daemon import LOGGER, NodeDaemon, Path, configure_logging, parse_args

    config = parse_args()
    log_file = config.log_file or f"logs/node_daemon_{config.node_id}.log"
    log_path = configure_logging(log_file)
    LOGGER.info("Writing node daemon logs to %s", Path(log_path).resolve())
    NodeDaemon(config).serve()
