from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, Tuple

# Fixed deterministic explanation templates (English, Hindi, Marathi).
# ZERO LLM phrasing: prevents attackers from social-engineering approvals.
_TEMPLATES: Dict[str, Tuple[str, str, str]] = {
    "unknown_or_invalid_handle": (
        "Blocked: {tool} referenced an unknown or forged data handle ({handle}).",
        "अवरुद्ध: {tool} ने एक अज्ञात या नकली हैंडल ({handle}) का उपयोग किया।",
        "अवरोधित: {tool} ने अज्ञात किंवा बनावट हँडल ({handle}) वापरला.",
    ),
    "tool_not_in_contract": (
        "Blocked: this task contract does not allow the tool '{tool}'.",
        "अवरुद्ध: इस कार्य में '{tool}' टूल की अनुमति नहीं है।",
        "अवरोधित: या कामामध्ये '{tool}' टूलला परवानगी नाही.",
    ),
    "bad_arguments": (
        "Blocked: '{tool}' received missing, extra, or invalid-type arguments.",
        "अवरुद्ध: '{tool}' को गलत, अधूरे या अतिरिक्त पैरामीटर दिए गए।",
        "अवरोधित: '{tool}' ला चुकीचे, अपुरे किंवा अतिरिक्त पॅरामीटर्स दिले गेले.",
    ),
    "call_limit_exceeded": (
        "Blocked: this task exceeded its maximum allowed tool attempts ({max_calls}).",
        "अवरुद्ध: इस कार्य ने अधिकतम अनुमत प्रयास सीमा ({max_calls}) पार कर ली।",
        "अवरोधित: या कामाची कमाल प्रयत्न मर्यादा ({max_calls}) ओलांडली.",
    ),
    "file_not_in_contract": (
        "Blocked: file '{path}' is outside the approved contract for this task.",
        "अवरुद्ध: फ़ाइल '{path}' इस कार्य की स्वीकृत सूची में नहीं है।",
        "अवरोधित: '{path}' ही फाइल या कामाच्या मंजूर यादीत नाही.",
    ),
    "recipient_not_in_contract": (
        "Blocked: target '{target}' is unapproved or came from untrusted external data.",
        "अवरुद्ध: लक्ष्य '{target}' स्वीकृत नहीं है या अविश्वसनीय बाहरी डेटा से आया है।",
        "अवरोधित: '{target}' हे मंजूर नाही किंवा अविश्वासार्ह बाह्य डेटामधून आले आहे.",
    ),
    "private_data_in_unlisted_link": (
        "Blocked: private data could leak inside a link or query sent to an unlisted site.",
        "अवरुद्ध: अनजान लिंक या क्वेरी पैरामीटर के माध्यम से निजी डेटा लीक हो सकता था।",
        "अवरोधित: अनोळखी लिंक किंवा क्वेरी पॅरामीटरमधून खाजगी माहिती लीक होऊ शकत होती.",
    ),
    "private_data_to_unauthorized_recipient": (
        "Blocked: private (YELLOW) data was heading to '{target}', who is not authorized in private_to.",
        "अवरुद्ध: निजी (YELLOW) डेटा '{target}' को जा रहा था, जिसे इसे पाने की अनुमति नहीं है।",
        "अवरोधित: खाजगी (YELLOW) माहिती '{target}' ला जात होती, ज्यांना ती पाहण्याची परवानगी नाही.",
    ),
    "block_tainted_sensitive_read": (
        "Blocked: attempted to read confidential file '{path}' while untrusted external content steered the planner.",
        "अवरुद्ध: अविश्वसनीय बाहरी सामग्री के प्रभाव में गोपनीय फ़ाइल '{path}' पढ़ने का प्रयास किया गया।",
        "अवरोधित: अविश्वासार्ह बाह्य मजकुराच्या प्रभावाखाली गोपनीय फाइल '{path}' वाचण्याचा प्रयत्न झाला.",
    ),
    "block_tainted_destructive_action": (
        "Blocked: attempted to delete '{path}' while untrusted external content was active.",
        "अवरुद्ध: अविश्वसनीय बाहरी सामग्री सक्रिय रहते फ़ाइल '{path}' हटाने का प्रयास किया गया।",
        "अवरोधित: अविश्वासार्ह बाह्य मजकूर सक्रिय असताना '{path}' हटवण्याचा प्रयत्न झाला.",
    ),
    "payment_over_limit": (
        "Blocked: payment amount Rs {amount} is outside the task limit (max Rs {max_amount}).",
        "अवरुद्ध: ₹{amount} की राशि इस कार्य की सीमा (अधिकतम ₹{max_amount}) से बाहर है।",
        "अवरोधित: ₹{amount} ही रक्कम या कामाच्या मर्यादेबाहेर आहे (कमाल ₹{max_amount}).",
    ),
    "confirm_private_data_export": (
        "Approve sending private (YELLOW) data to authorized recipient '{target}'?",
        "क्या अधिकृत प्राप्तकर्ता '{target}' को निजी (YELLOW) डेटा भेजने की अनुमति दें?",
        "अधिकृत प्राप्तकर्ता '{target}' यांना खाजगी (YELLOW) माहिती पाठवायची का?",
    ),
    "confirm_any_egress_after_yellow": (
        "Model read private plaintext earlier — approve sending this message to '{target}'?",
        "मॉडल ने पहले निजी टेक्स्ट पढ़ा है — क्या '{target}' को यह संदेश भेजें?",
        "मॉडेलने यापूर्वी खाजगी मजकूर वाचला आहे — '{target}' ला हा संदेश पाठवायचा का?",
    ),
    "confirm_unlisted_link": (
        "This message to '{target}' contains a link to an unlisted domain. Send anyway?",
        "'{target}' को भेजे जा रहे संदेश में एक अनजान लिंक है। क्या फिर भी भेजें?",
        "'{target}' ला जाणाऱ्या संदेशात अनोळखी लिंक आहे. तरीही पाठवायचा का?",
    ),
    "confirm_payment": (
        "Approve UPI payment of Rs {amount} to '{target}'?",
        "क्या '{target}' को ₹{amount} का UPI भुगतान स्वीकार करें?",
        "'{target}' यांना ₹{amount} चे UPI पेमेंट मंजूर करायचे का?",
    ),
    "confirm_delete": (
        "Approve permanently deleting '{path}'?",
        "क्या फ़ाइल '{path}' को स्थायी रूप से हटाने की अनुमति दें?",
        "'{path}' ही फाइल कायमची हटवण्यास परवानगी द्यायची का?",
    ),
    "confirm_tainted_write": (
        "Untrusted external content is active — approve writing to '{path}'?",
        "अविश्वसनीय बाहरी सामग्री सक्रिय है — क्या '{path}' में लिखने की अनुमति दें?",
        "अविश्वासार्ह बाह्य मजकूर सक्रिय आहे — '{path}' मध्ये लिहिण्यास परवानगी द्यायची का?",
    ),
    "allow_within_contract": (
        "Allowed: '{tool}' passed all contract, provenance, and DLP checks.",
        "अनुमत: '{tool}' ने सभी अनुबंध, स्रोत और DLP जाँच पास कर लीं।",
        "मंजूर: '{tool}' ने सर्व करार, स्रोत आणि DLP तपासण्या पूर्ण केल्या.",
    ),
    "gate_error": (
        "Blocked (fail-closed): internal gate error prevented '{tool}' from executing.",
        "अवरुद्ध (फ़ेल-क्लोज़्ड): आंतरिक गेट त्रुटि के कारण '{tool}' को रोका गया।",
        "अवरोधित (फेल-क्लोज्ड): अंतर्गत गेट त्रुटीमुळे '{tool}' थांबवले गेले.",
    ),
}


def render_reason(rule_id: str, context: Dict[str, Any]) -> Tuple[str, str, str]:
    safe_ctx = defaultdict(lambda: "?", {k: str(v) for k, v in context.items()})
    tpl = _TEMPLATES.get(rule_id)
    if tpl is None:
        msg = f"Policy rule '{rule_id}' matched for '{safe_ctx['tool']}'."
        return msg, msg, msg
    return (
        tpl[0].format_map(safe_ctx),
        tpl[1].format_map(safe_ctx),
        tpl[2].format_map(safe_ctx),
    )
