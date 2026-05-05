import streamlit as st
import re
import pandas as pd
import PyPDF2
import io

st.set_page_config(
    page_title="Data Leakage Detector", 
    page_icon="🛡️", 
    layout="wide",
    initial_sidebar_state="expanded"
)

PATTERNS = {
    "Credit Cards (Visa/Mastercard)": r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14})\b", 
    "Aadhaar Cards (IND)": r"\b\d{4}\s?\d{4}\s?\d{4}\b",
    "Email Addresses": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    "Phone Numbers (IND)": r"\b(?:\+?91[\-\s]?)?[6789]\d{9}\b"
}

def mask_data(data_type, text):
    """Masks sensitive data for secure display."""
    if "Credit Card" in data_type:
        return f"XXXX-XXXX-XXXX-{text[-4:]}"
    elif "Aadhaar" in data_type:
        text_clean = text.replace(" ", "")
        return f"XXXX-XXXX-{text_clean[-4:]}"
    return text 

def extract_text(file):
    """Extracts text from uploaded txt or pdf files."""
    try:
        if file.name.endswith('.txt') or file.name.endswith('.csv'):
            return file.getvalue().decode("utf-8")
        elif file.name.endswith('.pdf'):
            pdf_reader = PyPDF2.PdfReader(io.BytesIO(file.getvalue()))
            text = ""
            for page in range(len(pdf_reader.pages)):
                text += pdf_reader.pages[page].extract_text()
            return text
    except Exception as e:
        st.error(f"Error reading file: {str(e)}")
        return None

def scan_content(content):
    """Scans content against predefined regex patterns."""
    findings = []
    total_threats = 0
    
    for data_type, pattern in PATTERNS.items():
        matches = re.findall(pattern, content)
        if matches:
            unique_matches = list(set(matches))
            total_threats += len(unique_matches)
            
            for match in unique_matches:
                findings.append({
                    "Threat Type": data_type,
                    "Masked Data": mask_data(data_type, match),
                    "Status": "🔴 Critical" if "Card" in data_type else "🟡 Warning"
                })
                
    return findings, total_threats

def main():
    col1, col2 = st.columns([1, 5])
    with col1:
        st.image("https://cdn-icons-png.flaticon.com/512/2092/2092663.png", width=80) # Placeholder shield icon
    with col2:
        st.title("Enterprise Data Leakage Detector")
        st.markdown("Identify and quarantine personally identifiable information (PII) before it leaves your network.")

    st.divider()

    with st.sidebar:
        st.header("⚙️ Scanner Settings")
        st.info("Supported formats: .txt, .csv, .pdf")
        st.markdown("**Active Security Policies:**")
        for key in PATTERNS.keys():
            st.checkbox(key, value=True, disabled=True) 

    uploaded_file = st.file_uploader("Drag and drop a document to scan", type=["txt", "csv", "pdf"])

    if uploaded_file is not None:
        with st.spinner("Analyzing document layers..."):
            content = extract_text(uploaded_file)          
            if content:
                findings, total_threats = scan_content(content)
                st.subheader("📊 Scan Results")
                m1, m2, m3 = st.columns(3)
                m1.metric(label="File Scanned", value=uploaded_file.name)
                m2.metric(label="Total Threats Detected", value=total_threats)              
                if total_threats == 0:
                    m3.metric(label="Security Status", value="Secure", delta="0 Threats", delta_color="normal")
                    st.success("✅ No sensitive data detected. The document is safe to share.")
                else:
                    m3.metric(label="Security Status", value="Vulnerable", delta=f"-{total_threats} Threats", delta_color="inverse")
                    st.error("⚠️ Warning: Sensitive data discovered in the document. Review the audit log below.")
                    df = pd.DataFrame(findings)
                    st.dataframe(df, use_container_width=True, hide_index=True)
                    csv = df.to_csv(index=False).encode('utf-8')
                    st.download_button(
                        label="📥 Download Audit Report (CSV)",
                        data=csv,
                        file_name=f"audit_report_{uploaded_file.name}.csv",
                        mime="text/csv",
                    )

if __name__ == "__main__":
    main()