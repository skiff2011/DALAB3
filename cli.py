from client.cli import *  # noqa: F401,F403


if __name__ == "__main__":
    from client.cli import LOGGER, Path, TelnetCli, configure_logging, parse_args

    config = parse_args()
    log_file = config.log_file or f"logs/cli_{config.node_id}.log"
    log_path = configure_logging(log_file, include_console=False)
    LOGGER.info("Writing CLI logs to %s", Path(log_path).resolve())
    TelnetCli(config).run()
