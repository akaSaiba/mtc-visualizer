/**
 * Represents a cryptographic hash string, typically encoded in hex.
 */
export type Hash = string;

/**
 * A simplified representation of a TBSCertificateLogEntry for Merkle Tree Certificates (MTC).
 */
export interface CertificateEntry {
  subject: string;
  issuerLogId: string;
  validityExpiry: number;
  publicKeyHash: Hash;
}

/**
 * Represents a distinct node within the Merkle tree architecture.
 */
export interface MerkleNode {
  id: string;
  hash: Hash;
  left?: MerkleNode;
  right?: MerkleNode;
  entry?: CertificateEntry;
}

/**
 * Implements an append-only cryptographic Merkle Tree Log.
 * Provides core functionalities for tree construction, inclusion proofs,
 * and consistency proofs based on the MTC proposal.
 */
export class MerkleLog {
  public leaves: MerkleNode[] = [];
  public levels: MerkleNode[][] = [];

  /**
   * Cryptographically combines two child hashes using SHA-256.
   *
   * @param leftHash - The hash of the left child node.
   * @param rightHash - The hash of the right child node.
   * @returns A Promise resolving to the hex-encoded SHA-256 combined hash.
   */
  private async hashCombine(
    leftHash: string,
    rightHash: string,
  ): Promise<string> {
    const encoder = new TextEncoder();
    const data = encoder.encode(leftHash + rightHash);
    const hashBuffer = await crypto.subtle.digest("SHA-256", data);
    return Array.from(new Uint8Array(hashBuffer))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }

  /**
   * Appends a batch of new leaf nodes to the log and recalculates the tree structure.
   *
   * @param newNodes - An array of MerkleNodes to append to the existing leaves.
   */
  public async addNodes(newNodes: MerkleNode[]): Promise<void> {
    this.leaves.push(...newNodes);
    await this.buildTree();
  }

  /**
   * Constructs the 2D hierarchical representation of the Merkle tree from the current leaves.
   * Addotitionally handles the lifting of unpaired nodes for non power of two tree sizes.
   */
  private async buildTree(): Promise<void> {
    if (this.leaves.length === 0) return;

    this.levels = [[...this.leaves]];
    let currentLevel = this.levels[0];
    let levelIndex = 0;

    while (currentLevel.length > 1) {
      const nextLevel: MerkleNode[] = [];

      for (let i = 0; i < currentLevel.length; i += 2) {
        const left = currentLevel[i];
        const right = currentLevel[i + 1];

        if (right) {
          const combinedHash = await this.hashCombine(left.hash, right.hash);
          nextLevel.push({
            id: `L${levelIndex + 1}-${i / 2}`,
            hash: combinedHash,
            left,
            right,
          });
        } else {
          nextLevel.push({
            ...left,
            id: `L${levelIndex + 1}-${Math.floor(i / 2)}`,
          });
        }
      }

      this.levels.push(nextLevel);
      currentLevel = nextLevel;
      levelIndex++;
    }
  }

  /**
   * Generates an inclusion proof for a specific node.
   * The proof can be configured to stop at a specific sub-root for partial validation (this will be used to generate proofs to subtrees instead of the merkle root).
   *
   * @param targetNode - The leaf node to verify.
   * @param stopAtNode - (Optional) An ancestor node to stop the proof at, defaulting to the absolute root.
   * @returns An array of MerkleNodes representing the sibling hashes required for verification.
   * @throws {Error} If the target node is not found, or if the stopAtNode is invalid.
   */
  public getInclusionProof(
    targetNode: MerkleNode,
    stopAtNode?: MerkleNode,
  ): MerkleNode[] {
    let index = this.leaves.findIndex((l) => l.hash === targetNode.hash);
    if (index === -1) throw new Error("Node not found in log");

    let stopLevel = this.levels.length - 1;

    if (stopAtNode) {
      const foundLevel = this.levels.findIndex((level) =>
        level.some((n) => n.hash === stopAtNode.hash),
      );

      if (foundLevel === -1) {
        throw new Error("Target parent node not found in tree");
      }

      const expectedAncestorIndex = Math.floor(index / Math.pow(2, foundLevel));
      const actualAncestor = this.levels[foundLevel][expectedAncestorIndex];

      if (!actualAncestor || actualAncestor.hash !== stopAtNode.hash) {
        throw new Error("stopAtNode is not a valid ancestor of the targetNode");
      }

      stopLevel = foundLevel;
    }

    const proof: MerkleNode[] = [];

    for (let i = 0; i < stopLevel; i++) {
      const level = this.levels[i];
      const isRightChild = index % 2 === 1;
      const siblingIndex = isRightChild ? index - 1 : index + 1;

      if (siblingIndex < level.length) {
        proof.push(level[siblingIndex]);
      }

      index = Math.floor(index / 2);
    }

    return proof;
  }

  /**
   * Generates a Subtree Consistency Proof as defined in the MTC Draft.
   *
   * @param start - The starting leaf index of the target subtree.
   * @param end - The ending leaf index (exclusive) of the target subtree.
   * @returns An array of MerkleNodes representing the mathematical proof.
   */
  public getSubtreeProof(start: number, end: number): MerkleNode[] {
    const n = this.leaves.length;
    if (start < 0 || end > n || start >= end) {
      throw new Error("Invalid subtree boundaries.");
    }

    // No proof needed for the entire log
    if (start === 0 && end === n) return [];

    return this.subtreeSubproof(start, end, 0, n, true);
  }

  /** Recursive core of the MTC SUBTREE_PROOF algorithm. */
  private subtreeSubproof(
    targetStart: number,
    targetEnd: number,
    treeStart: number,
    treeEnd: number,
    b: boolean,
  ): MerkleNode[] {
    // Base case: target matches current tree
    if (targetStart === treeStart && targetEnd === treeEnd) {
      if (b) return []; // Verifier knows this hash
      return [this.getExactNode(treeStart, treeEnd)];
    }

    const n = treeEnd - treeStart;
    const k = this.largestPowerOfTwoSmallerThan(n);
    const split = treeStart + k;

    // Target entirely on the left
    if (targetEnd <= split) {
      const leftProof = this.subtreeSubproof(
        targetStart,
        targetEnd,
        treeStart,
        split,
        b,
      );
      const rightNode = this.getExactNode(split, treeEnd);
      return [...leftProof, rightNode];
    }

    // Target entirely on the right
    if (split <= targetStart) {
      const rightProof = this.subtreeSubproof(
        targetStart,
        targetEnd,
        split,
        treeEnd,
        b,
      );
      const leftNode = this.getExactNode(treeStart, split);
      return [...rightProof, leftNode];
    }

    if (targetStart !== treeStart) {
      throw new Error(
        `Cannot generate a single proof for an unaligned floating batch [${targetStart}, ${targetEnd}).`,
      );
    }

    const rightProof = this.subtreeSubproof(
      split,
      targetEnd,
      split,
      treeEnd,
      false,
    );
    const leftNode = this.getExactNode(treeStart, split);

    return [...rightProof, leftNode];
  }

  /** Returns the largest power of 2 strictly smaller than n. */
  private largestPowerOfTwoSmallerThan(n: number): number {
    if (n <= 1) throw new Error("n must be > 1");
    return Math.pow(2, Math.floor(Math.log2(n - 1)));
  }

  /** Finds the node representing the exact interval [start, end], equivalent to MTH(D[start:end]). */
  private getExactNode(start: number, end: number): MerkleNode {
    const totalLeaves = this.leaves.length;

    for (let l = 0; l < this.levels.length; l++) {
      const level = this.levels[l];

      const expectedIndex = Math.floor(start / Math.pow(2, l));

      const nodeStart = expectedIndex * Math.pow(2, l);
      const nodeEnd = Math.min(nodeStart + Math.pow(2, l), totalLeaves);

      if (nodeStart === start && nodeEnd === end) {
        return level[expectedIndex];
      }
    }

    throw new Error(
      `Sub-root representing interval [${start}, ${end}] not found. Check alignment.`,
    );
  }
}
