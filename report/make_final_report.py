"""Build the final submission report: cover + contents + Parts 1-5 + user manual (appendix).
    python make_final_report.py
Then Word (if installed) fills in the table of contents and saves a PDF next to it."""
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "23F-0584 23F-0570 23F-0543 IS Project.docx"
SOURCES = ["part0_cover.md", "part1_security_design.md", "part2_implementation.md", "part3_security_testing.md",
           "part4_decision_records.md", "part5_technical_documentation.md", "USER_MANUAL.md"]

subprocess.run([sys.executable, str(HERE / "build_docx.py"), *SOURCES, "-o", str(OUT), "--book"], cwd=HERE, check=True)

ps = f'''
$w = New-Object -ComObject Word.Application; $w.Visible = $false
$d = $w.Documents.Open("{OUT}")
$d.TablesOfContents | ForEach-Object {{ $_.Update() }}
$d.Fields.Update() | Out-Null
$d.Save()
$d.ExportAsFixedFormat("{OUT.with_suffix(".pdf")}", 17)
"pages: " + $d.ComputeStatistics(2)
$d.Close(); $w.Quit()
'''
r = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True)
print(r.stdout.strip() or "Word not available: open the .docx and update the table of contents (F9).")
