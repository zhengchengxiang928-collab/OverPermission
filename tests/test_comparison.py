from authz_tool.comparison import classify_similarity, similarity_score
from authz_tool.models import RiskLevel


def test_similarity_score_is_high_for_equivalent_json():
    left = '{"id":1,"name":"alice","updated":"2026-07-06T01:02:03"}'
    right = '{"name":"alice","id":1,"updated":"2026-07-06T04:05:06"}'
    assert similarity_score(left, right) >= 0.8


def test_similarity_score_is_low_for_denied_response():
    assert similarity_score('{"id":1,"name":"alice"}', '{"error":"forbidden"}') < 0.5


def test_classify_high_when_replay_success_is_strongly_similar_for_object_endpoint():
    risk, confidence = classify_similarity(200, 200, 0.91, "/api/users/123")
    assert risk == RiskLevel.HIGH
    assert confidence >= 0.85


def test_classify_info_when_replay_is_denied():
    risk, confidence = classify_similarity(200, 403, 0.9, "/api/admin/users")
    assert risk == RiskLevel.INFO
    assert confidence == 0.0
