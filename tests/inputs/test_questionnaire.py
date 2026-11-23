from fda_sbom.inputs.questionnaire import (
    QUESTIONS,
    Answer,
    answers_to_components,
    local_patch_notes,
    local_patch_notes_altered,
    unanswered,
    unknown_question_ids,
)
from fda_sbom.model import Confidence, Reason
from fda_sbom.normalize import merge


def test_question_ids_and_prompts():
    assert [q.id for q in QUESTIONS] == [
        "os", "rtos", "bootloader", "tls_crypto", "vendor_sdks", "cloud_services",
        "local_patches"]
    assert all(q.prompt.strip() and q.field for q in QUESTIONS)


def test_answer_becomes_component():
    [c] = answers_to_components(
        {"rtos": Answer(name="FreeRTOS", version="10.4.3", producer="Amazon")})
    assert (c.name, c.version, c.producer) == ("FreeRTOS", "10.4.3", "Amazon")
    assert c.provenance[0].source == "questionnaire"
    assert c.provenance[0].detail == "rtos"
    assert c.provenance[0].confidence == Confidence.customer_entered
    assert set(c.unknown_fields) == {"origin"}


def test_skipped_question_listed_unanswered():
    answers = {"os": Answer(name="Linux", version="5.10"), "rtos": Answer(skipped=True)}
    assert answers_to_components(answers)[0].name == "Linux"
    assert len(answers_to_components(answers)) == 1
    assert "rtos" in unanswered(answers)
    assert "os" not in unanswered(answers)


def test_skipped_with_name_still_skipped():
    answers = {"rtos": Answer(name="FreeRTOS", version="10", skipped=True)}
    assert answers_to_components(answers) == []
    assert "rtos" in unanswered(answers)


def test_missing_question_is_unanswered():
    assert "bootloader" in unanswered({"os": Answer(name="Linux", version="5")})


def test_patched_component_flagged():
    [c] = answers_to_components({"rtos": Answer(name="FreeRTOS", version="10.4.3", patched=True)})
    info = c.unknown_fields["upstream_match"]
    assert info.reason == Reason.unknown
    assert info.justification == "locally patched; upstream match unreliable"


def test_missing_version_becomes_unknown():
    [c] = answers_to_components({"os": Answer(name="Linux", version="  ")})
    assert c.version == "unknown"
    assert c.unknown_fields["version"].reason == Reason.unknown
    assert c.unknown_fields["version"].justification


def test_missing_producer_flagged():
    [c] = answers_to_components({"os": Answer(name="Linux", version="5.10")})
    assert c.producer is None
    assert c.unknown_fields["producer"].reason == Reason.unknown


def test_whitespace_name_with_version_is_placeholder():
    [c] = answers_to_components({"bootloader": Answer(name="   ", version="2021.01")})
    assert c.name == "unnamed-questionnaire-bootloader"
    assert c.version == "2021.01"
    assert c.unknown_fields["name"].reason == Reason.unknown
    assert c.unknown_fields["name"].justification


def test_version_only_answer_is_placeholder():
    [c] = answers_to_components({"os": Answer(version="5.10")})
    assert c.name == "unnamed-questionnaire-os"
    assert "name" in c.unknown_fields


def test_placeholders_for_different_questions_stay_distinct():
    comps = answers_to_components({
        "os": Answer(version="1"), "rtos": Answer(version="1")})
    assert {c.name for c in comps} == {"unnamed-questionnaire-os", "unnamed-questionnaire-rtos"}


def test_empty_answer_is_unanswered_not_component():
    answers = {"os": Answer()}
    assert answers_to_components(answers) == []
    assert "os" in unanswered(answers)


def test_same_name_for_two_questions_yields_two_components():
    comps = answers_to_components({
        "tls_crypto": Answer(name="OpenSSL", version="1.1.1"),
        "vendor_sdks": Answer(name="OpenSSL", version="1.1.1")})
    assert [c.name for c in comps] == ["OpenSSL", "OpenSSL"]
    assert {c.provenance[0].detail for c in comps} == {"tls_crypto", "vendor_sdks"}


def test_unknown_question_id_reported():
    answers = {"wifi_stack": Answer(name="X", version="1"), "os": Answer(name="Linux", version="5")}
    assert unknown_question_ids(answers) == ["wifi_stack"]
    assert [c.name for c in answers_to_components(answers)] == ["Linux"]


def test_malformed_answer_shape_never_raises():
    answers = {"os": "Linux 5.10", "rtos": None, "bootloader": {"name": "U-Boot"}}
    assert answers_to_components(answers) == []
    assert {"os", "rtos", "bootloader"} <= set(unanswered(answers))


def test_credentialed_url_is_scrubbed():
    [c] = answers_to_components({"vendor_sdks": Answer(
        name="https://user:s3cretpw@git.vendor.example/sdk/acme-sdk.git",
        version="1.0 https://bob:hunter2@host.example/x?token=abc123",
        producer="https://ann:topsecret@vendor.example/")})
    dumped = c.model_dump_json()
    for secret in ("s3cretpw", "hunter2", "abc123", "topsecret", "user:", "bob:", "ann:"):
        assert secret not in dumped
    assert c.unknown_fields["name_redacted"].reason == Reason.unknown
    assert "version_redacted" in c.unknown_fields
    assert "producer_redacted" in c.unknown_fields


def test_local_patches_is_notes_not_component():
    answers = {"local_patches": Answer(name="Patched FreeRTOS heap_4 for DMA alignment")}
    assert answers_to_components(answers) == []
    assert local_patch_notes(answers) == ["Patched FreeRTOS heap_4 for DMA alignment"]
    assert "local_patches" not in unanswered(answers)


def test_overlong_name_becomes_placeholder():
    [c] = answers_to_components({"os": Answer(name="x" * 3000, version="1")})
    assert c.name == "unnamed-questionnaire-os"
    assert c.unknown_fields["name"].reason == Reason.unknown
    assert "name_redacted" in c.unknown_fields


def test_overlong_version_becomes_unknown():
    [c] = answers_to_components({"os": Answer(name="Linux", version="9" * 3000)})
    assert c.version == "unknown"
    assert c.unknown_fields["version"].reason == Reason.unknown
    assert "version_redacted" in c.unknown_fields


def test_overlong_producer_becomes_none():
    [c] = answers_to_components({"os": Answer(name="Linux", version="5", producer="v" * 3000)})
    assert c.producer is None
    assert c.unknown_fields["producer"].reason == Reason.unknown
    assert "producer_redacted" in c.unknown_fields


def test_overlong_names_of_different_questions_do_not_merge():
    comps = answers_to_components({
        "os": Answer(name="x" * 3000, version="1"),
        "rtos": Answer(name="y" * 3000, version="1")})
    assert {c.name for c in comps} == {"unnamed-questionnaire-os", "unnamed-questionnaire-rtos"}
    merged, _ = merge(comps)
    assert len(merged) == 2


def test_origin_flagged_unknown_for_answer_and_placeholder():
    comps = answers_to_components({
        "os": Answer(name="Linux", version="5"), "rtos": Answer(version="1")})
    assert len(comps) == 2
    for c in comps:
        assert c.unknown_fields["origin"].reason == Reason.unknown
        assert c.unknown_fields["origin"].justification == "origin not asked in questionnaire"


def test_local_patch_note_altered_flag():
    plain = {"local_patches": Answer(name="Patched heap_4")}
    long = {"local_patches": Answer(name="x" * 3000)}
    assert local_patch_notes_altered(plain) is False
    assert local_patch_notes_altered(long) is True
    assert local_patch_notes(long) == ["…"]
