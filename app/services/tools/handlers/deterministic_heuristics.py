from app.services.analysis.header_heuristics import HeaderHeuristicAnalyzer

async def handle(request, state, package=None) -> list[dict]:
    analyzer = HeaderHeuristicAnalyzer()
    evidence_items = analyzer.analyze(package, state.case_id)
    filtered = [item for item in evidence_items if item.key not in {"from_replyto_mismatch", "message_id_domain_mismatch"}]
    if not filtered:
        filtered.append(analyzer._create_heuristic(
            state.case_id, key="deterministic_heuristics_complete", value=True, confidence=0.0,
        ))
    return [e.model_dump(mode="json") for e in filtered]
