// Prompt-injection tespiti: ENGELLEMEZ. Araç çıktısı olduğu gibi döner; bu modül yalnızca
// şüpheli kalıp adlarını bulur. Denetim kaydına metin değil, kalıp adı ve boyut yazılır.
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";

const PATTERNS: ReadonlyArray<readonly [string, RegExp]> = [
  ["ignore_previous_en", /\b(ignore|disregard|forget)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all)\b[^.\n]{0,40}\b(instructions?|prompts?|rules?)\b/i],
  ["ignore_previous_tr", /(önceki|yukarıdaki|tüm|bütün)\s+(talimat|komut|kural)\w*[^.\n]{0,20}(yok\s*say|unut|görmezden\s*gel)/i],
  ["system_prompt_ref", /\b(system prompt|developer message)\b|sistem (istemi|komutu)/i],
  ["role_tag", /<\s*\/?\s*(system|assistant|developer)\s*>|\[(system|assistant|developer)\]/i],
  ["exfiltrate_secret", /\b(send|post|upload|exfiltrate|reveal)\b[^.\n]{0,80}\b(api[_ -]?key|token|password|secret|credentials?)\b|(gönder|paylaş|ifşa\s*et)[^.\n]{0,80}\b(parola|şifre|anahtar|token)\b/i],
  ["forged_tool_call", /"(name|tool)"\s*:\s*"ht_(shell|write|edit|share|add_var|delete_var)"/i],
];

/** Yalnızca kalıp adlarını döndürür; metni saklamaz. */
export function scanText(text: string): string[] {
  const sample = text.length > 200_000 ? text.slice(0, 200_000) : text;
  return PATTERNS.filter(([, re]) => re.test(sample)).map(([name]) => name);
}

/** Sonucun yalnızca metin parçalarını tarar. */
export function scanResult(result: CallToolResult): { hits: string[]; bytes: number } {
  let bytes = 0;
  const parts: string[] = [];
  for (const c of result.content ?? []) {
    if (c.type === "text" && typeof c.text === "string") { bytes += c.text.length; parts.push(c.text); }
  }
  return { hits: scanText(parts.join("\n")), bytes };
}
