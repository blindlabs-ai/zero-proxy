{-# OPTIONS --cubical --safe --guardedness #-}
module ZeroProxyComposableLayers where

open import Cubical.Foundations.Prelude

-- Pure 7-bit ASCII Cubical Agda formalization of zero-proxy composable layers
-- (Ben L. Titzer static monomorphized layer algebra + von Neumann narrow waist):
--   1. Bypass hook monoid: associativity + left/right PassThrough identity.
--   2. Kernel safety dominance: KernelSafetyBypassHook at chain head dominates
--      any external application layer on ICMP/ICMPv6/ARP/TCP-22/raw TCP-80.
--   3. Weak commutativity quotient: disjoint external layers strictly commute;
--      overlapping layers do not commute (constructive Empty knockout).
--   4. Parametric UDP classifier + kernel cBPF coherence: PassThrough totality,
--      cBPF <-> userspace equivalence for arbitrary MagicSpec, and cross-protocol
--      counterfactual knockout (zero hardcoded protocol magic).
--   5. Parametric oblivious shaper header framing: arbitrary (padHdr, coverHdr)
--      strip/emit soundness + counterfactual distinction (zero vendor headers).
--   6. Default zero-proxy core stack neutrality (zero app-specific bias).
-- Constructive --cubical --safe proof with zero axioms or postulates.

data Bool : Type where
  false : Bool
  true  : Bool

data Nat : Type where
  zero : Nat
  suc  : Nat -> Nat

data Empty : Type where

record Unit : Type where
  constructor tt

andB : Bool -> Bool -> Bool
andB true  b = b
andB false _ = false

orB : Bool -> Bool -> Bool
orB true  _ = true
orB false b = b

notB : Bool -> Bool
notB true  = false
notB false = true

eqNat : Nat -> Nat -> Bool
eqNat zero    zero    = true
eqNat zero    (suc _) = false
eqNat (suc _) zero    = false
eqNat (suc m) (suc n) = eqNat m n

eqNat-refl : (n : Nat) -> Path Bool (eqNat n n) true
eqNat-refl zero    = refl
eqNat-refl (suc n) = eqNat-refl n

boolNotEq : Path Bool true false -> Empty
boolNotEq p = subst (\ b -> caseB b) p tt
  where
    caseB : Bool -> Type
    caseB true  = Unit
    caseB false = Empty

-- =========================================================================
-- 1. Bypass Hook Monoid (StaticBypassChain<A, B> + PassThroughBypassHook)
-- =========================================================================

data BypassAction : Type where
  takeOverUmem : Nat -> BypassAction
  passToProxy  : BypassAction
  passToKernel : BypassAction

actionNotEq-slot : {s1 s2 : Nat} -> (Path Nat s1 s2 -> Empty)
                -> Path BypassAction (takeOverUmem s1) (takeOverUmem s2) -> Empty
actionNotEq-slot neq p = neq (cong extract p)
  where
    extract : BypassAction -> Nat
    extract (takeOverUmem s) = s
    extract passToProxy      = zero
    extract passToKernel     = zero

natZeroNeqSuc : {n : Nat} -> Path Nat zero (suc n) -> Empty
natZeroNeqSuc p = subst (\ k -> isZero k) p tt
  where
    isZero : Nat -> Type
    isZero zero    = Unit
    isZero (suc _) = Empty

data PacketKind : Type where
  pktIcmp    : PacketKind
  pktIcmpV6  : PacketKind
  pktArp     : PacketKind
  pktTcp22   : PacketKind
  pktRawTcp80 : PacketKind
  pktHttp    : Nat -> PacketKind  -- path tag
  pktUdp     : Nat -> Nat -> PacketKind -- port tag, magic tag

Hook : Type
Hook = PacketKind -> BypassAction

idHook : Hook
idHook _ = passToProxy

composeAction : BypassAction -> BypassAction -> BypassAction
composeAction passToProxy    b = b
composeAction (takeOverUmem s) _ = takeOverUmem s
composeAction passToKernel   _ = passToKernel

composeHook : Hook -> Hook -> Hook
composeHook f g m = composeAction (f m) (g m)

thm-compose-id-l : (f : Hook) (m : PacketKind)
                -> Path BypassAction (composeHook idHook f m) (f m)
thm-compose-id-l _ _ = refl

thm-compose-id-r : (f : Hook) (m : PacketKind)
                -> Path BypassAction (composeHook f idHook m) (f m)
thm-compose-id-r f m with f m
... | passToProxy    = refl
... | takeOverUmem _ = refl
... | passToKernel   = refl

thm-compose-assoc : (f g h : Hook) (m : PacketKind)
                 -> Path BypassAction
                      (composeHook (composeHook f g) h m)
                      (composeHook f (composeHook g h) m)
thm-compose-assoc f g h m with f m
... | passToProxy    = refl
... | takeOverUmem _ = refl
... | passToKernel   = refl

-- =========================================================================
-- 2. KernelSafetyBypassHook Dominance Over Any External Application Layer
-- =========================================================================

kernelSafetyHook : Hook
kernelSafetyHook pktIcmp     = passToKernel
kernelSafetyHook pktIcmpV6   = passToKernel
kernelSafetyHook pktArp      = passToKernel
kernelSafetyHook pktTcp22    = passToKernel
kernelSafetyHook pktRawTcp80 = passToKernel
kernelSafetyHook (pktHttp _)   = passToProxy
kernelSafetyHook (pktUdp _ _)  = passToProxy

isSafetyFrame : PacketKind -> Bool
isSafetyFrame pktIcmp     = true
isSafetyFrame pktIcmpV6   = true
isSafetyFrame pktArp      = true
isSafetyFrame pktTcp22    = true
isSafetyFrame pktRawTcp80 = true
isSafetyFrame (pktHttp _)   = false
isSafetyFrame (pktUdp _ _)  = false

thm-safety-guard-dominates : (appLayer : Hook) (m : PacketKind)
                          -> Path Bool (isSafetyFrame m) true
                          -> Path BypassAction (composeHook kernelSafetyHook appLayer m) passToKernel
thm-safety-guard-dominates _ pktIcmp     _ = refl
thm-safety-guard-dominates _ pktIcmpV6   _ = refl
thm-safety-guard-dominates _ pktArp      _ = refl
thm-safety-guard-dominates _ pktTcp22    _ = refl
thm-safety-guard-dominates _ pktRawTcp80 _ = refl
thm-safety-guard-dominates _ (pktHttp _)   p with boolNotEq (sym p)
... | ()
thm-safety-guard-dominates _ (pktUdp _ _)  p with boolNotEq (sym p)
... | ()

-- =========================================================================
-- 3. Disjoint-Layer Commutativity & Overlapping-Layer Knockout
-- =========================================================================

predAction : Bool -> Nat -> BypassAction
predAction true  slot = takeOverUmem slot
predAction false _    = passToProxy

-- A generic data-driven takeover layer (MagicPrefixUmemHook):
-- claims a packet into `slot` when `pred m == true`, else passes to proxy.
predLayer : (PacketKind -> Bool) -> Nat -> Hook
predLayer pred slot m = predAction (pred m) slot

thm-disjoint-layers-commute :
  (pA pB : PacketKind -> Bool) (sA sB : Nat) (m : PacketKind)
  -> Path Bool (andB (pA m) (pB m)) false
  -> Path BypassAction
       (composeHook (predLayer pA sA) (predLayer pB sB) m)
       (composeHook (predLayer pB sB) (predLayer pA sA) m)
thm-disjoint-layers-commute pA pB sA sB m disj with pA m | pB m
... | false | false = refl
... | false | true  = refl
... | true  | false = refl
... | true  | true  with boolNotEq disj
... | ()

-- Counterfactual knockout: overlapping layers with distinct slots do NOT commute.
thm-overlap-noncomm-knockout :
  Path BypassAction
    (composeHook (predLayer (\ _ -> true) zero) (predLayer (\ _ -> true) (suc zero)) (pktUdp zero zero))
    (composeHook (predLayer (\ _ -> true) (suc zero)) (predLayer (\ _ -> true) zero) (pktUdp zero zero))
  -> Empty
thm-overlap-noncomm-knockout p = actionNotEq-slot natZeroNeqSuc p

-- =========================================================================
-- 4. Parametric UDP Classifier + Kernel cBPF Coherence (Zero Hardcoded Magic)
-- =========================================================================

record MagicSpec : Type where
  constructor mkMagicSpec
  field
    magicTag : Nat
    minLen   : Nat

record UdpPkt : Type where
  constructor mkUdpPkt
  field
    pktMagic : Nat
    pktLen   : Nat
    pktSid   : Nat

geNat : Nat -> Nat -> Bool
geNat _       zero    = true
geNat zero    (suc _) = false
geNat (suc m) (suc n) = geNat m n

cbpfAccept : MagicSpec -> UdpPkt -> Bool
cbpfAccept (mkMagicSpec m minL) (mkUdpPkt pm pl _) =
  andB (geNat pl minL) (eqNat pm m)

data UdpVerdict : Type where
  udpDrop        : UdpVerdict
  udpPassThrough : UdpVerdict
  udpSession     : Nat -> UdpVerdict

evalPassThroughUdp : UdpPkt -> UdpVerdict
evalPassThroughUdp _ = udpPassThrough

thm-passthrough-total : (pkt : UdpPkt) -> Path UdpVerdict (evalPassThroughUdp pkt) udpPassThrough
thm-passthrough-total _ = refl

evalMagicUdp : MagicSpec -> UdpPkt -> UdpVerdict
evalMagicUdp spec pkt with cbpfAccept spec pkt
... | true  = udpSession (UdpPkt.pktSid pkt)
... | false = udpDrop

userspaceAccept : MagicSpec -> UdpPkt -> Bool
userspaceAccept spec pkt with evalMagicUdp spec pkt
... | udpSession _   = true
... | udpPassThrough = true
... | udpDrop        = false

thm-cbpf-userspace-sound : (spec : MagicSpec) (pkt : UdpPkt)
                        -> Path Bool (cbpfAccept spec pkt) (userspaceAccept spec pkt)
thm-cbpf-userspace-sound spec pkt with cbpfAccept spec pkt
... | true  = refl
... | false = refl

-- Counterfactual cross-protocol knockout: distinct magic specs yield distinct verdicts.
specProtoA : MagicSpec
specProtoA = mkMagicSpec zero (suc zero)

specProtoB : MagicSpec
specProtoB = mkMagicSpec (suc zero) (suc zero)

pktProtoA : UdpPkt
pktProtoA = mkUdpPkt zero (suc zero) (suc (suc zero))

thm-cross-protocol-knockout :
  Path Bool (cbpfAccept specProtoA pktProtoA) (cbpfAccept specProtoB pktProtoA) -> Empty
thm-cross-protocol-knockout p = boolNotEq p

-- =========================================================================
-- 5. Parametric Oblivious Shaper Header Framing (Zero Vendor Header Coupling)
-- =========================================================================

record ShaperHeaderSpec : Type where
  constructor mkHeaderSpec
  field
    padHdrId   : Nat
    coverHdrId : Nat

shouldStripHeader : ShaperHeaderSpec -> Nat -> Bool
shouldStripHeader (mkHeaderSpec p c) hdrId = orB (eqNat hdrId p) (eqNat hdrId c)

thm-shaper-strips-own-pad : (spec : ShaperHeaderSpec)
                         -> Path Bool (shouldStripHeader spec (ShaperHeaderSpec.padHdrId spec)) true
thm-shaper-strips-own-pad (mkHeaderSpec p c) =
  subst (\ b -> Path Bool (orB b (eqNat p c)) true) (sym (eqNat-refl p)) refl

thm-shaper-strips-own-cover : (spec : ShaperHeaderSpec)
                           -> Path Bool (shouldStripHeader spec (ShaperHeaderSpec.coverHdrId spec)) true
thm-shaper-strips-own-cover (mkHeaderSpec p c) with eqNat c p
... | true  = refl
... | false = eqNat-refl c

-- Counterfactual: generic spec (0, 1) does NOT strip an unrelated vendor header (2).
genericHeaderSpec : ShaperHeaderSpec
genericHeaderSpec = mkHeaderSpec zero (suc zero)

thm-shaper-preserves-unrelated :
  Path Bool (shouldStripHeader genericHeaderSpec (suc (suc zero))) false
thm-shaper-preserves-unrelated = refl

-- =========================================================================
-- 6. Default Zero-Proxy Core Neutrality (Zero App-Specific Bias)
-- =========================================================================

defaultCoreHook : Hook
defaultCoreHook = composeHook kernelSafetyHook idHook

thm-default-core-http-neutral : (pathTag : Nat)
                             -> Path BypassAction (defaultCoreHook (pktHttp pathTag)) passToProxy
thm-default-core-http-neutral _ = refl

thm-default-core-udp-neutral : (portTag magicTag : Nat)
                            -> Path BypassAction (defaultCoreHook (pktUdp portTag magicTag)) passToProxy
thm-default-core-udp-neutral _ _ = refl

thm-default-core-safety-preserved : (m : PacketKind)
                                 -> Path Bool (isSafetyFrame m) true
                                 -> Path BypassAction (defaultCoreHook m) passToKernel
thm-default-core-safety-preserved m pf = thm-safety-guard-dominates idHook m pf
