"""The normal ExamVault workflow from Part 1 section 0.0, end to end."""
from tests.conftest import audit_rows

PAPER = b"%PDF-1.7 CS3002 Final Exam - Q1: Explain AES-GCM. Q2: What is IDOR?"


def test_exam_paper_lifecycle(exam):
    teacher, hod, printer = exam["teacher"], exam["hod"], exam["printer"]

    # 1. Teacher uploads the draft.
    doc = teacher.create_document()
    teacher.upload(doc, 1, PAPER, name="CS3002_Final_SetA.pdf")
    assert teacher.download(doc) == (PAPER, "CS3002_Final_SetA.pdf")

    # 2. HOD reviews as editor and uploads a corrected version (wrapped for every member, signed by the HOD).
    teacher.share(doc, hod, role="editor")
    assert hod.download(doc)[0] == PAPER
    corrected = PAPER + b" Q3: Define least privilege."
    hod.upload(doc, 2, corrected, name="CS3002_Final_SetA_v2.pdf")
    assert teacher.download(doc) == (corrected, "CS3002_Final_SetA_v2.pdf")

    # 3. Print office gets view access until a set time.
    teacher.share(doc, printer, role="viewer", expires_at="2099-01-01T00:00:00+05:00")
    assert printer.download(doc)[0] == corrected
    assert printer.download(doc, version=1)[0] == PAPER   # old versions were shared too

    # 6. Deleting removes the document for everyone.
    assert teacher.delete(f"/api/documents/{doc}").status_code == 200
    assert hod.get(f"/api/documents/{doc}").status_code == 404

    actions = [r["action"] for r in audit_rows()]
    for expected in ("DOCUMENT_CREATED", "DOCUMENT_UPLOADED", "SHARE_GRANTED", "VERSION_UPLOADED",
                     "DOCUMENT_DOWNLOADED", "DOCUMENT_DELETED"):
        assert expected in actions


def test_document_list_shows_only_my_documents(exam):
    teacher, ta = exam["teacher"], exam["ta"]
    doc = teacher.create_document()
    teacher.upload(doc, 1, PAPER)
    assert [d["id"] for d in teacher.get("/api/documents").json()] == [doc]
    assert ta.get("/api/documents").json() == []
