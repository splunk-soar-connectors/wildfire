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
from typing import get_type_hints

import httpx2
import pytest
from pydantic import ValidationError
from soar_sdk.action_results import ActionOutput, ActionResult, PermissiveActionOutput
from soar_sdk.app import App
from soar_sdk.exceptions import ActionFailure

from src.actions.detonate_file import (
    DetonateFileOutput,
    DetonateFileParams,
    _submission_failure_result,
    detonate_file,
)
from src.actions.get_pcap import GetPcapOutput, GetPcapParams, GetPcapSummary, get_pcap
from src.actions.get_sample import (
    GetFileOutput,
    GetFileParams,
    GetFileSummary,
    get_sample,
)
from src.actions.save_report import (
    SaveReportOutput,
    SaveReportParams,
    SaveReportSummary,
    save_report,
)
from src.app import create_wildfire_connector_app
from src.auth import SCM_AUTH_URL


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (
            ActionFailure("Reached max polling attempts."),
            "Reached max polling attempts.",
        ),
        (
            ActionFailure(
                "REST Api Call returned error, status_code: 500, detail: Internal error"
            ),
            "REST Api Call returned error, status_code: 500, detail: Internal error",
        ),
        (
            ActionFailure("Unable to parse reply from device: invalid XML"),
            "Unable to parse reply from device: invalid XML",
        ),
        (
            httpx2.ReadTimeout("report request timed out"),
            "REST Api to server failed: report request timed out",
        ),
        (
            httpx2.ReadTimeout("", request=httpx2.Request("POST", SCM_AUTH_URL)),
            "Timed out connecting to the OAuth2 token endpoint at Strata Cloud Manager (ReadTimeout)",
        ),
        (
            OSError("report connection closed"),
            "REST Api to server failed: report connection closed",
        ),
    ],
)
def test_file_detonation_polling_failure_preserves_submission_data(
    error, message
) -> None:
    app = create_wildfire_connector_app()
    params = DetonateFileParams(vault_id="vault-id", file_name="sample.pdf")
    upload_data = {
        "upload-file-info": {
            "sha256": "sample-sha256",
            "md5": "sample-md5",
            "filename": "sample.pdf",
            "size": "123",
        }
    }

    failure = _submission_failure_result(params, upload_data, error)
    assert App._adapt_action_result(failure, app.actions_manager, params) is False
    result = app.actions_manager.get_results()[-1]

    assert result.get_status() is False
    assert result.get_message() == f"Action failure in detonate file: {message}"
    assert result.get_param() == params.model_dump()
    assert result.get_data() == [upload_data]
    assert result.get_data()[0]["upload-file-info"]["sha256"] == "sample-sha256"
    assert result.get_data()[0]["upload-file-info"]["md5"] == "sample-md5"
    assert result.get_summary() == {}


@pytest.mark.parametrize(
    "upload_data",
    [
        {"status": "submitted"},
        {"upload-file-info": None},
        {"upload-file-info": "unexpected"},
        {"upload-file-info": [{"sha256": "sample-sha256"}]},
        {"upload-file-info": {"filename": "sample.pdf"}},
        {"upload-file-info": {"sha256": 123, "filename": "sample.pdf"}},
    ],
)
def test_failed_result_preserves_malformed_submission_metadata(upload_data) -> None:
    app = create_wildfire_connector_app()
    params = DetonateFileParams(vault_id="vault-id")
    failure = _submission_failure_result(
        params,
        upload_data,
        ActionFailure("Task id not part of response, can't continue"),
    )

    assert App._adapt_action_result(failure, app.actions_manager, params) is False
    result = app.actions_manager.get_results()[-1]
    assert result.get_status() is False
    assert result.get_data() == [upload_data]
    assert result.get_message() == (
        "Action failure in detonate file: Task id not part of response, can't continue"
    )
    assert result.get_param() == params.model_dump()


@pytest.mark.parametrize(
    ("identifier", "handler", "output_class", "params", "summary"),
    [
        (
            "get_sample",
            get_sample,
            GetFileOutput,
            GetFileParams(hash="sample-hash"),
            GetFileSummary(
                name="sample-hash",
                hash="sample-hash",
                file_type="",
                vault_id="vault-id",
            ),
        ),
        (
            "get_pcap",
            get_pcap,
            GetPcapOutput,
            GetPcapParams(hash="sample-hash", platform="Default"),
            GetPcapSummary(
                name="sample-hash.pcap", file_type="pcap", vault_id="vault-id"
            ),
        ),
        (
            "save_report",
            save_report,
            SaveReportOutput,
            SaveReportParams(id="sample-hash"),
            SaveReportSummary(
                name="sample-hash.pdf", file_type="pdf", vault_id="vault-id"
            ),
        ),
    ],
)
def test_fixed_outputs_preserve_sdk_result_envelope(
    identifier, handler, output_class, params, summary
) -> None:
    app = create_wildfire_connector_app()
    action = app.actions_manager.get_action(identifier)
    assert action.meta.output is output_class
    assert get_type_hints(handler)["return"] is output_class

    data = {"name": summary.name, "vault_id": summary.vault_id}
    message = f"Vault id: {summary.vault_id}, Name: {summary.name}, File type: {summary.file_type}"
    legacy = ActionResult(True, message, params.model_dump())
    legacy.add_data(data)
    legacy.set_summary(summary.model_dump())

    assert App._adapt_action_result(
        output_class(**data), app.actions_manager, params, message, summary
    )
    result = app.actions_manager.get_results()[-1]
    assert result.get_status() == legacy.get_status()
    assert result.get_message() == legacy.get_message()
    assert result.get_param() == legacy.get_param()
    assert result.get_summary() == legacy.get_summary()
    assert result.get_data() == legacy.get_data()

    with pytest.raises(ValidationError):
        output_class(vault_id=summary.vault_id)
    with pytest.raises(ValidationError):
        output_class(name=summary.name, vault_id=None)


@pytest.mark.parametrize("malware", ["yes", "no", None])
def test_file_detonation_preserves_dynamic_data_and_manifest_contract(malware) -> None:
    app = create_wildfire_connector_app()
    action = app.actions_manager.get_action("detonate_file")
    assert action.meta.output is DetonateFileOutput
    assert get_type_hints(detonate_file)["return"] is DetonateFileOutput

    data = {
        "upload-file-info": {"sha256": "sample-hash", "md5": "sample-md5"},
        "file_info": {"malware": malware, "vendor_extension": None},
        "task_info": {
            "report": [
                {"process": {"entry": []}, "new_section": {"007": [False, 0, None]}}
            ]
        },
    }
    params = DetonateFileParams(vault_id="vault-id")
    summary = PermissiveActionOutput(malware=malware)
    message = f"Malware: {malware}"
    legacy = ActionResult(True, message, params.model_dump())
    legacy.add_data(data)
    legacy.set_summary({"malware": malware})

    output = DetonateFileOutput(**data)
    assert isinstance(output, ActionOutput)
    assert App._adapt_action_result(
        output, app.actions_manager, params, message, summary
    )
    result = app.actions_manager.get_results()[-1]
    assert result.get_status() == legacy.get_status()
    assert result.get_message() == legacy.get_message()
    assert result.get_param() == legacy.get_param()
    assert result.get_summary() == legacy.get_summary()
    assert result.get_data() == legacy.get_data()
