import os
from src.utils.logging import logger
from src.utils.exceptions import BadRequestException, APIException

def test_logging():
    # Write a log
    test_msg = "Sprint 2 logger test message"
    logger.info(test_msg)
    
    # Verify file was created and contains the message
    log_file_path = "logs/app.log"
    assert os.path.exists(log_file_path), "Log file should exist"
    with open(log_file_path, "r") as f:
        content = f.read()
    assert test_msg in content, "Logged message should be in app.log"

def test_exceptions():
    try:
        raise BadRequestException("Invalid parameter", {"field": "apk_file"})
    except APIException as exc:
        assert exc.status_code == 400
        assert exc.message == "Invalid parameter"
        assert exc.details == {"field": "apk_file"}
