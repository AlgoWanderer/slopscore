import mongoose from 'mongoose';

export const STATUSES = ['queued', 'fetching', 'reviewing', 'done', 'failed'];

const finding = new mongoose.Schema(
  { ruleId: String, title: String, category: String, severity: String, file: String, line: Number, message: String, snippet: String, points: Number },
  { _id: false },
);

const category = new mongoose.Schema(
  { id: String, name: String, max: Number, penalty: Number, findingCount: Number, findings: [finding] },
  { _id: false },
);

const scanSchema = new mongoose.Schema(
  {
    owner: { type: String, required: true }, // lower-case: the cache key
    repo: { type: String, required: true },
    displayName: String, // "Owner/Repo" as the user typed it
    ref: String, // branch or commit asked for; null = default branch
    resolvedRef: String,
    commit: String,
    status: { type: String, enum: STATUSES, default: 'queued', index: true },
    error: { code: String, message: String },
    report: {
      score: Number,
      rawScore: Number,
      label: String,
      blurb: String,
      gate: { max: Number, serious: Number, reason: String },
      lowConfidence: String,
      truncated: Boolean,
      sizeFactor: Number,
      categories: [category],
      stats: mongoose.Schema.Types.Mixed,
    },
    durationMs: Number,
    requesterHash: String, // hashed IP, only for abuse limits
  },
  { timestamps: true },
);

scanSchema.index({ owner: 1, repo: 1, ref: 1, createdAt: -1 });

/** What the API returns: no internal fields. */
scanSchema.methods.toPublic = function toPublic() {
  return {
    id: this.id,
    repo: this.displayName ?? `${this.owner}/${this.repo}`,
    ref: this.resolvedRef ?? this.ref ?? null,
    commit: this.commit ?? null,
    status: this.status,
    error: this.status === 'failed' ? this.error : null,
    report: this.status === 'done' ? this.report : null,
    durationMs: this.durationMs ?? null,
    createdAt: this.createdAt,
  };
};

export const Scan = mongoose.models.Scan ?? mongoose.model('Scan', scanSchema);
