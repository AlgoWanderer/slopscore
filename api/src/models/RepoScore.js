import mongoose from 'mongoose';

// The latest score of each repository's default branch: names and numbers only, no code and no
// findings. Full reports are deleted after a day; this small record feeds badges and the
// leaderboard, and is dropped once nobody has scanned the repository for 90 days.
export const REPO_SCORE_TTL_DAYS = 90;

const repoScoreSchema = new mongoose.Schema(
  {
    key: { type: String, required: true, unique: true }, // "owner/repo", lower-case
    name: { type: String, required: true }, // "Owner/Repo" as typed
    score: { type: Number, required: true },
    label: { type: String, required: true },
    commit: String,
    sourceLines: Number,
    // Under 300 lines a score says little, so these repos stay off the rankings.
    small: { type: Boolean, default: false },
    scanId: String, // the latest full report, while it still exists
    scannedAt: { type: Date, required: true },
  },
  { versionKey: false },
);

repoScoreSchema.index({ scannedAt: 1 }, { expireAfterSeconds: REPO_SCORE_TTL_DAYS * 24 * 60 * 60 });
repoScoreSchema.index({ small: 1, score: -1 });

repoScoreSchema.methods.toPublic = function toPublic() {
  return { repo: this.name, score: this.score, label: this.label, commit: this.commit ?? null, small: this.small, scanId: this.scanId ?? null, scannedAt: this.scannedAt };
};

/** Records a finished default-branch scan. */
export function recordRepoScore(scan) {
  const report = scan.report;
  return RepoScore.findOneAndUpdate(
    { key: `${scan.owner}/${scan.repo}` },
    {
      name: scan.displayName ?? `${scan.owner}/${scan.repo}`,
      score: report.score,
      label: report.label,
      commit: scan.commit,
      sourceLines: report.stats?.sourceLines ?? 0,
      small: Boolean(report.lowConfidence),
      scanId: scan.id,
      scannedAt: new Date(),
    },
    { upsert: true },
  );
}

export const RepoScore = mongoose.models.RepoScore ?? mongoose.model('RepoScore', repoScoreSchema);
