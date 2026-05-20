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
   * Generates a standard consistency proof based on the MTC Proposal.
   * Provides the minimal set of nodes required for a Verifier to mathematically
   * bridge an older trusted tree state to the current tree state.
   *
   * @param oldSize - The number of leaves present in the previously trusted tree state.
   * @returns An array of MerkleNodes representing the consistency proof.
   */
  public getConsistencyProof(oldSize: number): MerkleNode[] {
    const m = oldSize;
    const n = this.leaves.length;

    if (m === 0 || m >= n) return [];

    const proof: MerkleNode[] = [];
    let index = m - 1;
    const isPowerOfTwo = (m & (m - 1)) === 0;

    for (let i = 0; i < this.levels.length - 1; i++) {
      const level = this.levels[i];
      const isRightChild = index % 2 === 1;

      if (isRightChild) {
        if (!isPowerOfTwo) {
          proof.push(level[index - 1]);
        }
      } else {
        if (!isPowerOfTwo && ((m >> i) & 1) === 1) {
          proof.push(level[index]);
        }

        const siblingIndex = index + 1;
        if (siblingIndex < level.length) {
          proof.push(level[siblingIndex]);
        }
      }

      index = Math.floor(index / 2);
    }

    return proof;
  }
}
