export interface HeaderAssessment {
  name: string;
  present: boolean;
  value: string | null;
  score: number;
  maxScore: number;
  description: string;
}

export interface SecurityReport {
  scorePercentage: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  totalScore: number;
  maxPossibleScore: number;
  headers: Record<string, HeaderAssessment>;
}

export class HeadersAnalyzer {
  private static readonly RULES: Record<string, { maxScore: number; desc: string }> = {
    'content-security-policy': {
      maxScore: 25,
      desc: 'Mitiga vetores de Cross-Site Scripting (XSS) e injeção de pacotes arbitrários.'
    },
    'strict-transport-security': {
      maxScore: 25,
      desc: 'Força comunicação estrita via HTTPS, mitigando ataques de Man-in-the-Middle.'
    },
    'x-frame-options': {
      maxScore: 20,
      desc: 'Impede o embutimento em iframes/frames, mitigando vulnerabilidades de Clickjacking.'
    },
    'x-content-type-options': {
      maxScore: 20,
      desc: 'Impede que o navegador execute farejamento de MIME-type fora do declarado.'
    },
    'referrer-policy': {
      maxScore: 15,
      desc: 'Regula o volume de metadados de requisição expostos via cabeçalho Referer.'
    },
    'permissions-policy': {
      maxScore: 15,
      desc: 'Restringe acesso a APIs de hardware sensíveis no navegador (câmera, microfone, geo).'
    }
  };

  public static analyze(rawHeaders: Record<string, string>): SecurityReport {
    let totalScore = 0;
    const maxPossibleScore = 120;
    const assessments: Record<string, HeaderAssessment> = {};

    for (const [headerKey, rule] of Object.entries(this.RULES)) {
      const value = rawHeaders[headerKey.toLowerCase()] || null;
      const present = value !== null;
      const score = present ? rule.maxScore : 0;

      totalScore += score;
      assessments[headerKey] = {
        name: headerKey,
        present,
        value,
        score,
        maxScore: rule.maxScore,
        description: rule.desc
      };
    }

    const percentage = Math.round((totalScore / maxPossibleScore) * 100);
    const grade = this.computeGrade(percentage);

    return {
      scorePercentage: percentage,
      grade,
      totalScore,
      maxPossibleScore,
      headers: assessments
    };
  }

  private static computeGrade(percentage: number): SecurityReport['grade'] {
    if (percentage >= 95) return 'A+';
    if (percentage >= 75) return 'A';
    if (percentage >= 60) return 'B';
    if (percentage >= 50) return 'C';
    if (percentage >= 15) return 'D';
    return 'F';
  }
}