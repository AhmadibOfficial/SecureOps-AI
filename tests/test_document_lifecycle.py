"""SEC-004: complete tenant-isolated document lifecycle and index cleanup."""
from .conftest import headers


def test_document_removal_requires_admin_and_tenant_ownership(ctx):
    client, admin, reader, other = ctx
    unique = "secureopsdeletionproofalpha"
    alpha = client.post("/api/v1/documents", headers=headers(admin), json={
        "title": "Alpha confidential policy", "text": f"Authorized policy contains {unique} for the response lead.",
    })
    beta = client.post("/api/v1/documents", headers=headers(other), json={
        "title": "Beta confidential policy", "text": f"Separate tenant also contains {unique} for the response lead.",
    })
    assert alpha.status_code == beta.status_code == 201
    alpha_id, beta_id = alpha.json()["document_id"], beta.json()["document_id"]

    assert client.delete(f"/api/v1/documents/{alpha_id}", headers=headers(reader)).status_code == 403
    # Cross-tenant deletion must not reveal or mutate an inaccessible resource.
    assert client.delete(f"/api/v1/documents/{alpha_id}", headers=headers(other)).status_code == 404
    assert len(client.get("/api/v1/documents", headers=headers(admin)).json()["documents"]) == 1
    assert client.delete(f"/api/v1/documents/{alpha_id}", headers=headers(admin)).json() == {"deleted": True}
    assert client.delete(f"/api/v1/documents/{alpha_id}", headers=headers(admin)).status_code == 404
    assert client.get("/api/v1/documents", headers=headers(admin)).json()["documents"] == []
    assert client.get("/api/v1/documents", headers=headers(other)).json()["documents"][0]["id"] == beta_id

    # Search results and the FTS backing index must both forget deleted chunks.
    assert client.app.state.db.search("alpha", unique) == []
    assert len(client.app.state.db.search("beta", unique)) == 1
    with client.app.state.db.connection() as con:
        assert con.execute("SELECT COUNT(*) FROM chunks WHERE doc_id=?", (alpha_id,)).fetchone()[0] == 0
        assert con.execute("SELECT COUNT(*) FROM chunks_fts WHERE chunks_fts MATCH ?", (unique,)).fetchone()[0] == 1
    events = client.get("/api/v1/audit", headers=headers(admin)).json()["events"]
    assert any(e["action"] == "document.delete" and e["outcome"] == "ok" for e in events)


def test_no_document_deletion_by_anonymous_or_cross_tenant_reader(ctx):
    client, admin, reader, other = ctx
    doc = client.post("/api/v1/documents", headers=headers(admin), json={
        "title": "Response procedure", "text": "Containment tasks are reviewed by the security lead.",
    }).json()["document_id"]
    assert client.delete(f"/api/v1/documents/{doc}").status_code == 401
    assert client.delete(f"/api/v1/documents/{doc}", headers=headers("invalid")).status_code == 401
    assert client.delete(f"/api/v1/documents/{doc}", headers=headers(other)).status_code == 404
    assert client.get("/api/v1/documents", headers=headers(admin)).json()["documents"][0]["id"] == doc
