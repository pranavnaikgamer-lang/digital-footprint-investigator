# Digital Footprint Investigator

Review what a single public webpage reveals to visitors. The Streamlit dashboard groups page metadata, links, TLS information, technology hints, tracker references, HTTP headers and cookie attributes.

## Run locally

Use Python 3.11 or newer. In PowerShell, open the extracted folder and run

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Choose **Try offline demo** to explore a fictional campus garden. Select **External** in Links. The table and filtered CSV now contain only the garden club link. Open Overview to see why the example cookie deserves review.

## Sharing results

Use **Export → Counts only** for a summary without page text or identifiers. The demo and incomplete flags give context. Detailed downloads can contain query parameters, IP addresses and other sensitive data. Review them before sharing. Clear the report when finished.

## Scope

Use only with public pages you own or have permission to review. Keep the app local. The server fetches one page and follows limited redirects. It does not execute JavaScript or visit discovered links. A tracker reference does not prove tracking. Header presence alone cannot establish security. Error responses and truncated pages give an incomplete view.

## Offline tests

Run `python -m unittest -v test_footprint` in the environment with dependencies installed.
