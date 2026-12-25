export type KnownAnswer = {
  name: string;
  hash: "keccak256" | "shake256";
  rampLength: number;
  outputLength: number;
  hex: string;
};

// Known answers, copied from the lists keccakRamps, shake126Empty, shake126Ramps and
// shakeLongRamps of
// https://raw.githubusercontent.com/ethereum/lean-sphincs/f563f22fd4c0b08921627a74915a1b9e7422285d/formal/Tests/Vectors.lean
// The input of each is a ramp: the bytes 0, 1, ... rampLength - 1, modulo 256.
export const knownAnswers: KnownAnswer[] = [
  {
    name: "keccak256 ramp 0",
    hash: "keccak256",
    rampLength: 0,
    outputLength: 32,
    hex:
      "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
  },
  {
    name: "keccak256 ramp 135",
    hash: "keccak256",
    rampLength: 135,
    outputLength: 32,
    hex:
      "cbdfd9dee5faad3818d6b06f95a219fd290b0e1706f6a82e5a595b9ce9faca62",
  },
  {
    name: "keccak256 ramp 136",
    hash: "keccak256",
    rampLength: 136,
    outputLength: 32,
    hex:
      "7ce759f1ab7f9ce437719970c26b0a66ff11fe3e38e17df89cf5d29c7d7f807e",
  },
  {
    name: "keccak256 ramp 137",
    hash: "keccak256",
    rampLength: 137,
    outputLength: 32,
    hex:
      "ac73d4fae68b8453f764007c1a20ce95994187861f0c3227a3a8e99a73a3b1db",
  },
  {
    name: "shake256 ramp 0 read 126",
    hash: "shake256",
    rampLength: 0,
    outputLength: 126,
    hex:
      "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6" +
      "fc821c49479ab48640292eacb3b7c4be141e96616fb13957692cc7edd0b45ae3dc07223c8e92937bef84bc0eab862853" +
      "349ec75546f58fb7c2775c38462c5010d846c185c15111e595522a6bcd16",
  },
  {
    name: "shake256 ramp 135 read 126",
    hash: "shake256",
    rampLength: 135,
    outputLength: 126,
    hex:
      "c45dae624ad8a2f5aa7bac9d7557737fd91c96eedb70a6be5574d57a844eade07f4056bf081a1098101cea8132188c42" +
      "2136feb4687d1e2209f3fd28bedfb8f4468cba8501763511f507c9c14537403bf7804a89607b4c3f5afd484ec0c411c6" +
      "1e61d8784b2a0cb281ef9f44a4e32732adaba131875b0e34d587d1e63fea",
  },
  {
    name: "shake256 ramp 136 read 126",
    hash: "shake256",
    rampLength: 136,
    outputLength: 126,
    hex:
      "b7ff4073b3f5a8eabd6e17705ca7f6761a31058f9df781a6a47e3a3063b9d67a757e8dbf043dac48d2154e46d59c0b9e" +
      "8bc36ba035153691fbe83b9eff5dae4a0aa01d73c984c49adc271297af1baa96931f24ef47a11781fed7722a293e2236" +
      "47e4be704fd5d63ee4e15a4a7cf7ad586b561b840e6225e6aae344dbe9a1",
  },
  {
    name: "shake256 ramp 137 read 126",
    hash: "shake256",
    rampLength: 137,
    outputLength: 126,
    hex:
      "01d90952c642a5eb2a8fc9d713f843a45d7ac05132dddcb2efc9bebc27e37bcbe42130c36f3540250ab11796980e7736" +
      "83f28d07f0f838606fb9c45e452bd38fb9ed42c8994cbad998a1971cf3d7bc763f40cb04fefe876a20c27ece851d4895" +
      "39e1eaa5ecd62bb20bdad6526819462c6e4efb71a45c5b46dd012647abd1",
  },
  {
    name: "shake256 ramp 0 read 137",
    hash: "shake256",
    rampLength: 0,
    outputLength: 137,
    hex:
      "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6" +
      "fc821c49479ab48640292eacb3b7c4be141e96616fb13957692cc7edd0b45ae3dc07223c8e92937bef84bc0eab862853" +
      "349ec75546f58fb7c2775c38462c5010d846c185c15111e595522a6bcd16cf86f3d122109e3b1fdd94",
  },
  {
    name: "shake256 ramp 136 read 300",
    hash: "shake256",
    rampLength: 136,
    outputLength: 300,
    hex:
      "b7ff4073b3f5a8eabd6e17705ca7f6761a31058f9df781a6a47e3a3063b9d67a757e8dbf043dac48d2154e46d59c0b9e" +
      "8bc36ba035153691fbe83b9eff5dae4a0aa01d73c984c49adc271297af1baa96931f24ef47a11781fed7722a293e2236" +
      "47e4be704fd5d63ee4e15a4a7cf7ad586b561b840e6225e6aae344dbe9a15fb155e4fa2ab7d7df09be06d83195c8892a" +
      "2e6c5b56dadbb8f808ac517e305957e7e7cca407f39840a00bb60e35638bf0e2d551fb0e2703b4eb654c53427abb3932" +
      "a40afb86b76373e6d8e3cfb91f3afa5412c6f1b9882876d7e458199d28d69fec8f6162b42243a85f2d2f63281c36f776" +
      "623fb8cbd9e0664f492887059e38afbdee2b7861bbcb2ab0909ea36d91962dfbaa95eb700ce10e88cfa3b7911a24d648" +
      "b1bf2b782c7c7a0867dbae51",
  },
];
