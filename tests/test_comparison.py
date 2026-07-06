from authz_tool.comparison import classify_similarity, similarity_score
from authz_tool.models import RiskLevel


def test_similarity_score_is_high_for_equivalent_json():
    left = '{"id":1,"name":"alice","updated":"2026-07-06T01:02:03"}'
    right = '{"name":"alice","id":1,"updated":"2026-07-06T04:05:06"}'
    assert similarity_score(left, right) >= 0.8


def test_similarity_score_strips_volatile_json_keys_case_insensitively():
    left = '{"id":1,"name":"alice","Updated":"2026-07-06T01:02:03"}'
    right = '{"name":"alice","id":1,"Timestamp":"2026-07-06T04:05:06"}'
    assert similarity_score(left, right) == 1.0


def test_similarity_score_is_low_for_denied_response():
    assert similarity_score('{"id":1,"name":"alice"}', '{"error":"forbidden"}') < 0.5


def test_similarity_score_is_low_for_different_identity_values():
    assert similarity_score('{"id":123,"name":"alice"}', '{"id":456,"name":"alice"}') < 0.70


def test_similarity_score_is_low_for_case_insensitive_identity_key_values():
    assert similarity_score('{"Id":123}', '{"id":456}') < 0.70


def test_similarity_score_is_low_for_nested_identity_values():
    left = '{"data":{"id":123,"name":"alice"}}'
    right = '{"data":{"id":456,"name":"alice"}}'
    assert similarity_score(left, right) < 0.70


def test_similarity_score_is_low_for_nested_case_insensitive_identity_key_values():
    left = '{"data":{"Id":123}}'
    right = '{"data":{"id":456}}'
    assert similarity_score(left, right) < 0.70


def test_similarity_score_is_low_for_list_item_identity_values():
    left = '[{"id":123,"name":"alice"}]'
    right = '[{"id":456,"name":"alice"}]'
    assert similarity_score(left, right) < 0.70


def test_similarity_score_keeps_business_date_values():
    left = '{"id":1,"date":"2026-07-06"}'
    right = '{"id":1,"date":"2026-07-07"}'
    assert similarity_score(left, right) < 1.0


def test_classify_high_when_replay_success_is_strongly_similar_for_object_endpoint():
    risk, confidence = classify_similarity(200, 200, 0.91, "/api/users/123")
    assert risk == RiskLevel.HIGH
    assert confidence >= 0.85


def test_classify_high_for_uuid_object_endpoint():
    risk, confidence = classify_similarity(
        200,
        200,
        0.95,
        "/api/users/550e8400-e29b-41d4-a716-446655440000",
    )
    assert risk == RiskLevel.HIGH
    assert confidence >= 0.95


def test_classify_high_for_user_id_query_endpoint():
    risk, confidence = classify_similarity(200, 200, 0.95, "/api/orders?user_id=123")
    assert risk == RiskLevel.HIGH
    assert confidence >= 0.95


def test_classify_info_when_replay_is_denied():
    risk, confidence = classify_similarity(200, 403, 0.9, "/api/admin/users")
    assert risk == RiskLevel.INFO
    assert confidence == 0.0
