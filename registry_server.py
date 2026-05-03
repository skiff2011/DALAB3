from registry.server import *  # noqa: F401,F403


if __name__ == "__main__":
    from registry.server import LOGGER, Path, configure_logging, parse_args, serve

    config = parse_args()
    log_path = configure_logging(config.log_file)
    LOGGER.info("Writing registry logs to %s", Path(log_path).resolve())
    serve(config)
