# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
from urllib.parse import urlsplit

from soar_sdk.exceptions import ActionFailure


def validate_base_url(value: str) -> str:
    """Require an absolute HTTP(S) URL without changing the configured value."""
    if any(character.isspace() for character in value):
        raise ActionFailure("base_url must be an absolute HTTP(S) URL")

    try:
        parsed_url = urlsplit(value)
        _ = parsed_url.port
    except ValueError as error:
        raise ActionFailure("base_url must be an absolute HTTP(S) URL") from error
    if (
        parsed_url.scheme not in {"http", "https"}
        or not parsed_url.hostname
        or parsed_url.username is not None
        or parsed_url.password is not None
        or parsed_url.query
        or parsed_url.fragment
    ):
        raise ActionFailure("base_url must be an absolute HTTP(S) URL")

    return value


def validate_timeout(value: int) -> None:
    if value <= 0:
        raise ActionFailure("Detonate timeout must be a positive integer")
