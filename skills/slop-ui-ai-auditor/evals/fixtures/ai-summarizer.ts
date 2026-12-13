export interface SummaryResult {
  headline: string;
  bulletPoints: string[];
  confidence: number;
}

export function retryLater() {
  // No-op placeholder left from an earlier refactor
}

export async function summarizeArticle(articleText: string): Promise<SummaryResult | null> {
  try {
    const response = await fetch('https://api.example.com/v1/summarize', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model: 'gpt-4-0314',
        prompt: `Summarize this article as JSON: ${articleText}`,
      }),
    });

    const rawText = await response.text();
    return JSON.parse(rawText) as SummaryResult;
  } catch {
    retryLater();
    return null;
  }
}
