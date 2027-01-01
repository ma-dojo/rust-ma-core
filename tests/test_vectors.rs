//! Conformance vectors from `did-ma-test-vectors-v1.1.md` (ma-spec 1.1).
//!
//! ML-DSA-65 signing is randomised, so these tests verify the pinned
//! signatures and digests rather than regenerating them.

use ma_core::{
    ipns_from_secret, Did, Document, EncryptionKey, Envelope, Message, SigningKey,
    VerificationMethod, DOCUMENT_SIGNING_DOMAIN, MESSAGE_SIGNING_DOMAIN,
};

const SENDER_IPNS_SEED: [u8; 32] = [0x01; 32];
const SENDER_SIGNING_SEED: [u8; 32] = [0x02; 32];
const SENDER_ENCRYPTION_SEED: [u8; 64] = [0x03; 64];
const RECIPIENT_IPNS_SEED: [u8; 32] = [0x04; 32];
const RECIPIENT_ENCRYPTION_SEED: [u8; 64] = [0x06; 64];
const TIMESTAMP: &str = "2026-08-08T12:00:00Z";
const PROTOCOL: &str = "/ma/1.1.0";

const SENDER_DID: &str = "did:ma:k51qzi5uqu5djmw2yvf8kk5cdjc1ddc00o4d5sjwi6f79xzcay9j3gkddw5uu4";
const RECIPIENT_DID: &str = "did:ma:k51qzi5uqu5dl8cqdm55eo0f82otn275obmjlib72ujuxzrlvy69flpaygfhj0";
const SIGNING_KEY_MULTIBASE: &str =
    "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\
    qeSiBxRUyU";
const ENCRYPTION_KEY_MULTIBASE: &str =
    "z9LYcwHBrpiXgPrkqEmEtrbJWjfJ7CsNHuAEfhCSCUX5AtJCrgA8RJuvKdSsLzcx1GAWSrL3MLvi\
    8Svir2nTS3KUgjVwsD15RH3wZxDcymSowf6D5wrV2crykrpJEa7FyrXADtSCwiUCpqaamtJo7p9s\
    YkrGR4Wts1Ur5YW2yPde81pUtVSNsFksJ4peoAWG1e8EqXpfpnB5Rk4pWUpE3TsJRHwLXgYCvANw\
    WDBnem3hxgGWXB4bVEZ3MKBmnV5mqeKdNWf7sRSjX3PRCovXH51QFxLtS6PfS97we221Z3Xd5ptN\
    nEB9cCeeSgTRz9MjS8xW9THAmqpwsYwBq2qzvp1fMRNQpBeHVYvL64x6zns5Yg7rJnzR6QcjgszV\
    ojzqew1oVnH1W3XKqTGsDtD9rxLTSGfBSFB1ARMTds7MuUrLsALUQeZZirc7nhT6rrvtUBaxrHHe\
    LdpxJfTtFVkfsVaAsS5RkPcZR3cFN3QmyUDXeeqGX1p7aDfM5QmEL6FLBb1LRSt4wxigMU8FM9ru\
    MUea1dhdT22sCYD1W7e3k1o8zySaxWaqX1nRyHs5Wd28Y4U6u7Wkz91cWXrb8khRBa8TnR4Es4i1\
    7gbv6919Kar7hxWFsHonGgjLp9fEoeqsc76XRxGKAupPFUHBySP6EX4QWTwENx5i6yfzJrECPiKs\
    NBBQoxP8v72ggATPZ9pBtqjgry8N6ruhYjp514XAu4EcmNu48ujjRcoNKw1wA8x8xnvuT7hFhtjA\
    HmdYPikmqgWCHbHcCbuJPK27ZV32EV8xzTkuUS6gB1ZYTb5TrAHzSL5EGUxMMcYuVwSMzCsSpd8C\
    ZXBa6ihRjdkSbAsBASaTc2Se9ha9yugguAaXACDaVmAYCKANnpwvrLVEEFmCNmmY7GEbefjrHYwb\
    7eFD111STMUZDexxyKxVhDShY3BdiX654scqPACLAG29rQtTjUZ41UttWWQhKD2Ur37wxRitL4iu\
    mruzRq6s6dB1hH32uwjCwLFg8XMoCDUjTWzdYktnA9RqkmTnZDBrqjaSLBgg13ogTNGr8oPt1qhj\
    tyZRL9zVD4R57wx2Nvyw3vX3kjN5D4C55VYF9hRD3TjSiyBv3UYjtmHfSCtvchiacGuehE7ZbpdW\
    8oYLtR2xFD3McbK2eEeuy91kJKRQXvj5ZzYT8tPMd7zQqABFZUBneBvGaxZ6zb335qT1GMYPvd7Y\
    1rRYnCvBq187gyTC2hkj5G4xUxr5EqeUMJ1Qh5wbgQuVVP7yaK9XvDucwBAazaJDDPayCQWEhJWe\
    bxKGAuBNcXr2XCaqQQmEGmwQQ2qDt2JPrRaBhWqiNMhMkEbAfHXn43dLseiot8MgthSRp372kCfx\
    BmhdrF86EPa7qgRfhDdKVL1me4f7kmKC3eykqR21kY4voqLpj9RAv9GsDg3VpaNXwGFCWrYBbzYo\
    mH6FKu6GTeNjyYaKUEj9ZRWMEqY6jK1mG9Xc3QRV6h7xYFgE8neX1tiz5ZaBpNs1j9aCchgsjT2s\
    z7rdJoBfaECfVoj3qdvMXSRroHNn2Y79nwgZsMQSkWgXGvWRAWPYDVEy6AtXzM1BZ7pw1mMRkdv7\
    PL1YqBr7qsqVxzvNP4yEchFk3";
const PAYLOAD_LEN: usize = 5229;
const PAYLOAD_BLAKE3: &str = "533aaa9df9b3a6eaefb4b1efb0840db4a5e8af12e1ba230dbaca92a705df48b9";
const DOCUMENT_SIGNING_INPUT_LEN: usize = 5235;
const PROOF_VALUE: &str =
    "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\
    MWyv6UGigYRdvvTNbdjtD19RjM3uihCbNWFa";

const MESSAGE_ID: &str = "V1StGXR8_Z5jdHi6B-myT";
const MESSAGE_CREATED_AT: u64 = 1_786_190_400;
const MESSAGE_EXP: u64 = 1_786_194_000;
const MESSAGE_CONTENT: &str = "0068656c6c6f";
const MESSAGE_CONTENT_HASH: &str =
    "d0416d535eed961023fa692b60977a04a89bd5f37d7c03ef08f58fa72e402361";
const UNSIGNED_HEADERS_CBOR: &str =
    "aa6269647556315374475852385f5a356a64486936422d6d795462746f784b6469643a6d613a\
    6b3531717a693575717535646c386371646d3535656f306638326f746e3237356f626d6a6c69\
    623732756a75787a726c76793639666c7061796766686a3023696e626f78636578701a6a7728\
    506466726f6d784b6469643a6d613a6b3531717a693575717535646a6d7732797666386b6b35\
    63646a633164646330306f346435736a776936663739787a636179396a33676b646477357575\
    3423616c6963656474797065781a6170706c69636174696f6e2f766e642e6d612e6d65737361\
    67656870726f746f636f6c692f6d612f312e312e30696372656174656441741a6a771a406973\
    69676e6174757265406b636f6e74656e74486173685820d0416d535eed961023fa692b60977a\
    04a89bd5f37d7c03ef08f58fa72e4023616b636f6e74656e74547970656a746578742f706c61\
    696e";
const MESSAGE_SIGNING_INPUT_LEN: usize = 350;
const MESSAGE_SIGNATURE: &str =
    "adf1873f3ea5d107a79bc3db17e010203b776412a3c270bd3d06f3a4755550bed8500150b78a\
    ca53f66cf22fa5fb7fc7b036128336b1531d9fdd1ff194569375413a86956767c1d5ecd6e19d\
    abd60465f76786d67c5942bd4babe7d9afc30e952e547f816ba9eafacfb34239f0985d35be06\
    d96a88eccde851c2288982f46de56afda6d68f497f0bbe69437ebe311a8cfcb1ed3ee54e06ac\
    9ce7176d80d195834be5a6778051a07ddfc7787bfb420b0680af6bc7957f287f78a1e5024c3a\
    b3dce5d346a9e079f8deece9fd9b7e5048943ca2a039a41006826ab270629e24c1e61c4ac7fa\
    6682b8c0d17d9a1a620f90fb03f8af88d284d92022844f05472c99fd7e01b37a954434ff66f3\
    f7726d647982a6229638e845b1db4bca9cc53cbc82df1e278edbcd834217e937460017196c95\
    ed7221d8ebc5ef2489685e0beba208b56846cf79c02e83f4543664af63f221112bca0c3ae841\
    95ee90c45e08a7a38dc2cdd923efc92536b0d13ee92ec43740464a4e5f134e1732813947223c\
    4049e813a776e57373a8934386a91c6a783b7805b0e1266c264858f71c860580300e511b533a\
    c06d119947ec83b632adffc828e4b04a426e1303e51dce9eb32ff4a005a8beb1d65941a71034\
    d2469e8f1d054417dcc4d30ba0f51002b4dccf24348acb45fb6bf566d92253ba1dcb5961e36d\
    2ac508334421805bee1f2f6d1b4677200198abb9a8fb9b3473e6476f30d66881d45acc4d9618\
    5be68934d606d9f5aec28aed6aa65c325470fdb7ae9641d727d3c336a7abfa421ffa15030a41\
    4558917d5322c64b23a5385f2e06558c5903b97f80691cfacd691d30c256cc69e0d191b86a0f\
    0742a194c88d66d2413de98b266e56bd558c679c030dbddbe807ec6031364028e1facae8514f\
    ea0288b4e0a9cbd68d1ba5d55e9c225c9820bb7c30766ee1fab85a93cd6d8ae581cc5bba555a\
    32547e6fbd1b1b79b0c9f2216258940bc2d1ef6edd199f0eb5b948092b86275e9d3985ea063e\
    0fad3baeccf7cf0fbbc70f9c40642a71179aec087cb565a8cb5a963e75401afe18f32d610952\
    854c96d14bee72a15e47eb476f9b309cee132b2c03643b2990b3d1921a947435ac255e1dd2f6\
    7ec49dccbc75071b3eba2cabc35d81305fe0f80e6b1ff5980d611a0dfeac21fcbb2a5fb8f2c2\
    18f2146495e6fbcc68c9799295052d5004df2bb476d460a7e3d10b57dc74cc8b789603db17a2\
    9082e7b64cf637be1123760810ffaff886af7ede3cb8f3f4927e7b4f93ceb909271ec09b2317\
    142a6a59116f194c67faeb4374dbb185ad814b96d9bd643dadb2fb28e2d13ea61d4daa537370\
    211ad66b02facd4cdc0fd3b31497a147508a6489ac37b5ebd82410b3fd508b27c0ca4799fff9\
    76a72cbe0b4bad1da5b6035c07188cb5cfe967b5b6681db94876155b92e53709977ca019075e\
    31dc9e9497faf0a68afbee5d98c5c340bb1c6f0a7fae3587d4dd5d13557853639b09ec0bb15a\
    7624e9084da86dd0d414ddcb0134ffc57e4689dcf62122c5378f00e38571ce62bddf349b41e6\
    bb13e8ff555bf7f11153fbcd74cd530c47ee3eda9a5e8dff89a08bf391ca065a43d4e6140af6\
    38927833263c1650f5d60aae1de39382cc181770b8f16432956c7064439b9d0fb3700073ee48\
    c6bf43e4ff00975953ba53a8a8eff591eb6e8d86bd3e3747466804e28103325dd44123c25a27\
    d7d48586f0b676db4240a59a781ec162d08d19c8198efa5a295a7a94262eaad0387142d29e26\
    f7dbea9d7f464ed169700970b02acbd57b56214642f272c979ac09f4403986e345f32a72e988\
    42991e120304ee7cf5c421ee1e562a445b24ef8a0e089cfb0ad86863563eed68f392b2f24c66\
    e5837c6bac10997e8c18c4a37895a33543116851b925a1a302284ef1016f3417d5020dd30565\
    21c23a30bafbb97776db1712adfe9ec85bf991dce4fb761d86952e54b93c850a2dd704a17a77\
    d30c0b1d957fe8dc9384b4ab912200795327ffa20dfa03b7b4c44fba30d9efb91d3d85d6829f\
    bb35b2ddb3be975b1295c2fb0a5ba4bc275801d09358b8b5abf193208d1344e1ca31bc495f1c\
    0c82c1f23eb2892b7608ccd95464dbb3dbb223d6c6e02353542c82c01f08e588bc3eb2fc6473\
    6dd9638be1b8a63bb35da3c24eaaa7513e1b80806331aa31db91c1d09834d399a94a6ae04432\
    3c8a6db19127e3f705f333d113c81ef6ae2e30ad5db4867b600cc7d304838478461c961ce03b\
    95dcb8fe5cd56a0e00c3aa88fd96c6914f669138dd0e55f248cbd28c26e88b5a4735d9542f42\
    4b640c976510e6d96884692c9c4005db73dbcd21a0f2812e441b59f42bd1ac32ab361d318f1b\
    71093fb0ba9c3dccc6f479351c766428bcdfac041bab17b854b702dd541875e3a1d2ab4632ab\
    2b878f960d3f5487e764932448df80250f0910c7a152169e5917bda48366f38ada07749720b5\
    1532ec5e477aefa579b2c7e2b2ca9f7e4c25613c0018e33ef5ea96308cad285663e1c74f50a2\
    7342696fcb34f82dd169ceb28e1559480d849b6d255514964134f4a08a6626772db7947bf8fb\
    13a2f8971ca8c509d2ff5830da516f448d560d462193d96d37cdaa3d2711ad02b841a8d30eb2\
    5e43bc1e12ee965dfc807644d484edadc4209529211d6ba1238190f9aa45bc533e99f3a15d40\
    e6ebb7d0d62d9df6e1fb39a3ab91e8e3e4d3de39f110ebc06759089eab45220f71f860b6062b\
    fa44765f88d20c1d071ce2ad9e4cf0b6daf6211b959363877d99d496cbd2afee033d2f489506\
    6329eb64f5d02b3375dfecf50b862081a40364ba29f994e2f2900578a68d2daa333947c8ada2\
    a5708bee3a7964ad08847392bb57c81b3a5837f114f0874402af1eedb474bc97419f87911afe\
    16dba21fbc2f9e972962536fc2280790008978bd87822831eca5eed7d50777c541b212a29c7a\
    89373d24b6d86a8c383577bf27c8f8323a66db026957c841b8a3a960f6cd9ff5b1dd05274fe4\
    0cf787602c50d5acbf6e1924e87905f38034a89298efbc63ac68b34a0bffd9f55bf3ad147c06\
    9f876939d380127e1a7f7d498a8576d82c8cf633c8bfc79f32a5a923b2cb4e59bcf9ec716500\
    18ab89855c812f73a95304610dc441fa357d07aaa9647fd72c749060ab930ad12302c650737e\
    b41635a98e4471f1e992b8708fa6b741ea2c71bd6f6e97b324e633d3f798decfd9f062f5e053\
    7ec9ef7077972d799d444601102f8860dd08ad04f91ca15cb513d3f05dad147948e1cf9764db\
    64755c496d859fde3da2de101df06a9d25081f84f08f97885c0c4d66c46447f142d6c51c3216\
    987e83161c467b9f530e7af952c30cfb5d8b8bf32a5787afa9786b555a44aec3e5f8eacbe84f\
    0e6739b07c182a902e12038119f3adb37b56683a310f53e8942b0bf4b88f9da42cd4476e05c6\
    241b487e21e372caae3680409454e3614868a00fd91a888ec389f384a821b479da568978fde1\
    0281689f08d88b2b892c9c7d4220e6baf12e18d7bdfc152e9b2c24d51ae0f1dc3cef6ed8dfee\
    5c1f298698655ef89d342dc312a0b252f9adeda0fa7b656a052cedd64d0750f48cded40757c3\
    895a50cd175470ae32203859b163c5532560cd800a3924953c684664541be82721fe0b4e6d19\
    b575e850b3302aaa3439c9044ea7b4464b514b1b8b8de102934712633ba5159c1bd120dcbe20\
    9e8700db6867c319764c9dc0cc0293a72f831279d1104cd6a594ed70ca5de42fc2d9c910f8c7\
    5c9e2cb48ed16dc65088801a9ad6f1e6f51b0f41556f92dbdbc664ac0a4e965459786ee7428e\
    e647e696a426dbcc9924a58e00288a8b2247c7592190a9e51a1231d451e18522cc5e1f3c175b\
    e67aa74805011eb91e145557aa0b31b15859056637c36885ce977695df9fea7cfdd8c7de22a1\
    69849414eee8809c2cd04f132539a743e33de8f2ef4d7c4be6d5d0e920b13f19cee1ea5013d6\
    da21152bc6f701cedaba44fe14b6caf6a7194646f4f098575445643503be264d752603cd3129\
    5c27018ba96445778e0a8720573073b51ed4fe73c48407a0e7756c1c5915e94a710956794ac8\
    1be66c5a899d775ca41aa36db177c98947f4fb53d07982fd3f94d177d137a52bdc6e4fe1db9e\
    933d500cce846c70a643d55c5d90b53163a9f335003b00aea296e302169105815b95f0676c5f\
    411992532535bd9b356f1284a382224e561e75af77f2ab5d8ecda8b8d28b83474763b9cb8a73\
    b8e057353a1802ad7ff51410694307ae1c0ac67cdf8e1332fa02a75454be8d596f48de6df9f8\
    82c2a5cb2c5656cc730859dcb1737df6d042c1c6d3db1d00677b5669b378710bdc031aa77f6b\
    84140ad2a3378b346998fdf807afafefa3d43679aebb05a125d5ef4af31b7d856e32de6e7084\
    ddd2b20ffe57032736c0053dd1fb0026c5c8543be9fb0b1260792d7ba153b859866833933a2b\
    04dfec24370814bb55cd1185d8d64befaba34574ec39f0ab4eb0f8633e1096d2f1565db72f83\
    4a2d0aebeb67d2b2d7321fad55d857012d7db370deca5377ca7d2e7fee293f4d5e96caffbe4b\
    d5edfbbaf715970f40a05d7b29fd1d1be43c5e6288909fbc42585c638896c4d1f0131b787fa3\
    a9cae1e7242a50526f87d7f498cf4d5b99bb0000000000000000000000000000000000060f18\
    202226";

const ENVELOPE_MESSAGE_ID: &str = "V1StGXR8_Z5jdHi6B-myU";
const ENVELOPE_CREATED_AT: u64 = 1_798_845_383;
const ENVELOPE_EXP: u64 = 1_798_848_983;
const ML_KEM_CIPHERTEXT: &str =
    "8c1e2b64ad3db0865de3136ed0db63f2de2ea98d95e8307cdd2523521cc749dec8fc07901401\
    2262299fc8c9f0dbb2187ce0a65cfd1cdb72f7a286ddb436534325ab215dd4fb23041c208e9d\
    64d065a5e1985199b52520d34a2723cf9c07ec7d418827d8981d4d390f4d1d97a5fc94c447d6\
    296c476e39b6348a29053f7f664c831200238accb50245767bc5ce3a41a3670f64af3a735871\
    6d85854d1ed24bb63d150cccf27562edfcc84be0bb0ffa3d41f6830cb08e0aab845efb71b169\
    835e0809534c3324992d3c604a89928e81c40ae49b2a5ae63abd531809102184886040dcb930\
    02cfc717af25826422746554047241aa3b21332cacf77aa048dc63dd6855cd3d9150e635f171\
    622c2e71f08163e40bab1ebf2d9215a59b186e4969fd88abd344b8676856c0f6916f02e07350\
    6a4c4cf4941cdbf50d6b74223022119b9a9808559bc8b3ff166178fc05453cd42d072197bf09\
    87bd302e66950a4fc70f7ec74362cf5a8e8f4d3305851fc2e6d9c7503944a5ca7fea1c836a91\
    6adfa93bb0a1753f7b33c48396d0513f0a9b1a685eecb8861b3e2a68c9a34f5b2d23088b9b00\
    c20f19faa5b9e37a592f0ad2831044bc57fdc365f29d8f02fa5629b7e08a9a3d94785dddd0df\
    84300f45801076bcfc2930b59da822e1fe4fdc09442dbee12b9271b5af112f2cf3b7b62292f7\
    76324af8b3165126b45a99e35b11220247db0d55f6a87aeadd2c6fd28528970ae0471d903682\
    3e0bbf42be6cc2d306078f99445af90f47fc3a293f41552ea4746b6d9bbdc3fb570c10f7015d\
    6bdbc08b509f41511940744d78505e449f720a47be3a28633b5a8fba6227b653d48e6d797511\
    6c1afbce97a8746317fb1cc079b4ad6bbbea2367b9583070e6964093253289617249bf316777\
    fd45a35035760666587a70363a6335401415f412f81c88ac79f960427ec1dfedf88f7cc051a9\
    3bf40f4ab256171289e5f24545194fc0798d3ccda72b5b1e57202942314b04bcc083e50b1da5\
    aeb4f5287055b3824dbda9a51cca70eb2a7e4e9c03f4c14650f2f2d5c0935278b2d8e547a647\
    47b101a3830cc0e0cf46686780b3fa29eaa858567250646bbe0c3defd9b0bcc15b47e66290ca\
    0497ea708f0fe367927e6b3c02e0474b70cd12cf7d39bf7f7256e429f297d4ed42b34c729205\
    22e99d9dd1ad2a5f880c1bce9bad92b1594030a0554b4a39f35f740a9ae3fe2dcfcd27fe303f\
    c231983c28603146b86dbc5876a4419df67f105fa4ee4c81384c5a63fc3966f58d4af773e67a\
    feb45eaf717d0c6e09fa15ea488283b534b7173ea7688d3e215ed1063b835b20fef065342c4c\
    bfa97f71bd86da431098be6b4f9c26d1c7fca7e5afd3d3fbcac583abc5f00868da96a91bfb2f\
    a598e8e858736b7c9d3d6c86a5df78323e73462662988343422fe0d5d796cb95b7b3dd463f3c\
    0d713535454b0e959408f282bc96ecf473cb9f2e52d3dc91f2e5a77477110c14952b6441cec0\
    4bac2ce0d5b880a49bfaf8d282c707fa913d12d801ac33c3";
const ENCRYPTED_CONTENT: &str =
    "bd523a93c23848d913d9887cae12f076b7200559fb30586335abe80c80d5478af80611c6e5d1\
    a30f245efe0742dd";
const ENCRYPTED_HEADERS: &str =
    "c50085e8c19954ee7e8ced4474d1ddc91e36037d601d368c7085dbec4702603b7027db258e60\
    d0f7e778152ae2d81a0c793c9b860ee3b01ae1c45090875fd4daa58d57c4f21ee6a0bdfb758f\
    2a347c6f0aa4b173b4caa13341fdf4e0b4b7cc972723129730909bdf7743f21947fac9287ea6\
    7c13918ae57b6f658b090fdca7cf1056bdf3753550a1bcd17a87650363fb59f67f95375fa220\
    ad38664e8ca567bdd5c24bbf73c01fd5ff1ade2a7ecf8b378613ae48365f328e7a87710a673a\
    00be9c823635e947b5e94c1e4783c7b9d14fb9521edb9642c779c798a2702fb47cc4ea5313fc\
    834bfd4cb243e46c9cda424af6e065f9d7238d32dc5ea25e6bb04441d496d86c3e0f3a865210\
    316e0618fb0f5a60c7b4ba991a853fa5cd191a190c5f13f5655f4555f2aee46c9af8569e566d\
    8f40e258d5ac8b614a3d0e2a7bb8359e3eca77e683e80c548b82fce74dd84cdfda7360e8a2ca\
    c98195e49a2cf042129fe88e21008a7f94c6723f3e52815b0405d7b91c4f5b0cec752ec324f1\
    18619adb4d9d92b65812a500a2fdf64fa92430b74d6b1d59de39778171c4d6443a37f5aa1f3a\
    33f9eec4dd9caa5d7631d6d6dac4ae0acaf6c3bec39a165ccf380c67701b5c652f7b055dfbfb\
    a180975cba5a8e3caa6ac0d9693ad1adf0a342536be61db6fc1f1747bb1e98ca6feaf99da427\
    6b60b30563432a7063b3ce949a64e4357020b89a31c9821a1dec6019dcd1cdcdbd5b60e43c2e\
    5758cf07cd5fd5ad1277d13de47dd6c73287ef05c10dec3fd71a0b38c5adeeed68f2f3d1885a\
    097d6dcf6e2b33ecc8cf03863405ccbd8369e879b7c0b92dc0cdc21399c4b38685f191cbfa19\
    41fd3ae1d8b4c7f94e8a18ce95f5a103dedd7d5618014a6a0d7da9101969f75c8eda6b8f63d3\
    291aa2e197f6dada98d4536abd765f778eb22da60792a9bdb61f0a9ae76ed041b370c0bb8b3b\
    e3f49850d5cae7bd58c0f5a7bf1f7b87edb5279fb5e06941e8be68a95596a337997147b6840a\
    a50daaae402a8b1ac674befefa3f94bf6002ddb8c8c616b142207e3700c7e88ae93e254f15ed\
    1fd3ced398d0faf1cd5952f691e87dcc2ae59ece227337a4729aebff349b62c3d38aba674e26\
    fd2ea639d533eaa19f5f651091bd9b57e49335037ecde4e7cbf16601c384cc94f706cc0f36bd\
    df0d6f98a44e619ab07e0801cdf3a6ef82e438f9fccc6bab23c92d15976adec1ff7b3da6ab9f\
    028085e691e8a4d9c061e85370e4b6a3200894e2b95e0661a42eb52c9f7ffb4cf3c53fd6d48d\
    0de1163a0aecdcd585858286d03fc80e66fbbe7253a0849d2b592faae05a9bcb6b915cf7a57f\
    c360ce495459dd25a2543a8bb0873a326ec5135293958bf80354e1671e90712a91d47aad6ecf\
    044d4e385fc30e207892b50f43e5970321ce91f3dea3128492414de27f63c3175a71b99efcee\
    530639f7ca520ae846b5176d089cc6eaeaccb665bfeb76858a7ca191b5e36e54b566bf00c38b\
    6319a1550181d2b65b1dc61bb736e3b7fe182d8fd9ac92c1fa821dc7385a01227e619aab3bb0\
    27819867a7795bbb4054acdadfdfe095a32f6cdcea142d406e440d65f710661f86aa2b63b148\
    301a219fddbbb1d95b8a83d9764328ca510f0be3fb1520c32b7ee853b0cc5af539a2a5f933da\
    1d979bc15374de103f71f4d2d6dd4be0c2f20913ab0ad26c92d0cd6c693e6d4fe95c4d26c385\
    aaf9fcb22df842419d67965bb81f4c3654fff17a82d57b57dd0aec112d0625452a5304b61456\
    08037fdf96006c990a4eea9df71af48da477a06b6dc3e2265224ad93a8c022802074a094dc8d\
    f746d44ba5a56fa7ef6d6efc0008d84e752efefa67fb341436ce27731830a203518ac137773b\
    359c9943efd1ed1103f33d7c8d14723fdb8e5b5d8584622daac147d755a342a8a5bd9159d2d2\
    c799e46ef038ae91591eb0b4a8882e255d979d822694d1ad735f56ed0501ccb47350ba6a3693\
    f73901ec0ee7e446b1fc7034e4781d781f028d9dd5adc73ea4c3d2a9b6b26758b1753d056801\
    8b8b3fa4f376983cc864157a1b23f2ac4388c6302b9bb35bf8cb59f04945e8aa89e0d61510c2\
    afc3a740950527ad58ef6ded63b0e7147e7334f1fb02e700215b4d12f28e92bac43dfde8f699\
    e645404afa706355abd976c21bffaac7603e436893095591aa5b1a793a11caa27e7736a25720\
    fd6a37a4260bade9e197e9e883cc9c919495fcac281a6b1feb0b3021d5706655e17961d00ec1\
    1e97a6409914f16a24f5095b978d2fc44150acb61e6089b157cfb156f23ab4403e4efad8f3ee\
    1810e943d797047b920c86f8007bb733b52c341d3844f0a2156c05497237e87abe199e5acdb0\
    8d6521747d8b7f42b1a0604c1b1e2b58f7ddef74deb0836e747b30413a77cc1c3b1673a42006\
    a4619a740f5daa9b22723c70adb5cfecc7da1bea4efaf16d9feaf6035877b342e5ffc89b0de7\
    8f4d0b25c765713585aaa29298130a0294481f1c6b2eccac4d746fd94f8687f5af7245fe4c06\
    af8b5ef2607a4e8aab58514da73f4154c7c11b9aa2babe5df07018158dc8ba8938d6eac06325\
    484a8e8c531f62dbc2c3669e5ad2796c9bd301cee6ff41fa7f6d103acf4abd1a065b4989a1a5\
    0f294ba41ecc5c03c9ffda46f6d7a560c3388e3d1b1c3057d9c9e3f1e2510d5f5d8965fee6f6\
    f7313ddbbed006dfe409c054caf302972723a202405231a3cb2a184a483dd7375e95b4abc79b\
    f06d3e0586f6af051772a047256f0705d8c631437359c1fb5fbbb64e74be3117ee8ed921e792\
    eff88642bab1137a30d84d3acbe05a8caed54b5e6c5eaa1480d01b35d64268fab235389e3c27\
    801b1beeaf60bd447935eacf7fbeed82b95a94f20f68758ec84a5399a6085cfd97e26c432292\
    916fcfe877ef23ab6356333ba3ca7577b432ce9fb04dc35295eedc509598b57da467fa39956c\
    617ed224639f8ed7509335413d8d069fefbad5136c681beab8412410153acd0a9d463bfe5882\
    37fec19ed4618e97631ea08828967abd373c90dedb66092cc6d84af00e06c04cfa59871da5eb\
    f973cbfba2d655414a2a67fa0e7a21f0429cd22df77221e4a86a1ada9de25f81c32c44238c67\
    aa38b0ec773646e5833d267a22c918b4e1534173f3d491e543b2a87348d5407b2f2c63b3d980\
    ae086a3ce7c7ba02235ea8f578958c27d0ca4d77831cbd19864108e1fe396e9e2fd501822670\
    ca6c894629debc80bd38ef468c91c3d59fcd0750717997f762e8337aa603355095c41eb7f507\
    5ad8171763492b3ec87fe1988f88b584825f02bd3bc028c4c5c02e5f404b92405b6d5e574265\
    083c025c1175167ccd06989a67f05dffeaeca5b9ca1807f99cd1832744752266ecf912e24e19\
    4fa1bcb750f8dcb0c06f0a7a8db8a5161cbd808c92e7bdfa7ac67c4bd43e9b66b0c46ec9322d\
    9f48560a959aad7f6c8faf774aa300e3fe4903ba8ac4016e2ffd3cff029604075a434312fd60\
    ac815c64b913b98dc60494af2aa9ff1bef032ae43d7ff8f23a42d15f673fe7dbb3f89aa2a0ff\
    6fc218954805517b5d16d7ba056d4675dbcc7b91f0b465686d9a82490781ebd6140ab3246387\
    228e53b7f6784f5300086abdf042dec1c8954ad821107707b5c5178a8f01a7d7ed4b6f876a8d\
    0bc71923e3fd6a95a3408fc26277f4f293c6a920e04ea2b75c4864d72d89d958e4c526ae9fa6\
    345799a32d0aac1d046ce68573b6ca4fe57836ef9ab8e3639c26e8013896f7c02bdfc5c9a892\
    a4492cfeab4542430f8dfdb865f5ddce68fe6d688e9bd974ed3ec480bbe2b153b46e43323f6c\
    11b93c5726c261f810e7c42e641efd2876186601b9f512ed1e78ec4b2c995959008acfce8b65\
    fc8c8a9325b45ee63c7b92bd6820b0d50f987a84fa95fa8edce9803cd3596f10321ad11c6d46\
    7ffcb40862d25d97415b12884d066ca7060b5eecacc086d46b1c595ce12e2d7c74dfcacb75b5\
    0a92f960f63b804f7a19d3f2c0c8ceb262e7c9bfd26d52f45f1706ba903bdbdd6bfa924c7c76\
    67b3ef0c03fdbcb557a0d4487eb3be4500d33100d4a7c852a5e93bebcfa72d86a5469a132979\
    f278feb516fb3ebbfaee0e9fefb0486d8753cae05e8bb6d23ec75f7f6d177ad50dc3f04eb228\
    6420f93ef764c819d9b4380abeaf8990b82f5a5f32a17d250fffb06e4c40509fc80612a77f57\
    f1e61755b8236255b1cdc0de183362c9ffabd4f7b87c2aefde945498f1273ddcceb1a7d9c132\
    b11f7d658d6f3a42ff358663584bf79d99b98942d47d42a4730b4afd5961fbfc65ad440c5b13\
    5b0e7d8268a15557184eaaa5f569e3eaba747a1cb8cce30d4a01d1d3d00ae04802ea5c243d78\
    724fbeee2aac37001873ba2c0b7dd98c109c824e551490df50c20e5ce114ca523d1a62e57d6e\
    d225d0898fbd269be4e263f367770bebf9530ebcebbaf04b4502b784a16fafb605283604d83e\
    6f26ef2fbca583437496042907fa9dae855f98063ff696f52e541695dd6c1d6d3ca88e1639e9\
    c65e720d5c79b8c6a1115e03aae727fba00e6bea947ee33bf919212f14c5f5855222c480fb69\
    295cf9d8d7265d88ad2290d39027c963427bd98006e0ebc00e2a2ccf55a9b361b74d06932775\
    e134f75afc3d89bee70f04b757ce99c35652d1c1ddfef2dcf3d56185afbb32fda17d94dd57c8\
    b2b12a75c361ecbfea8ba2aa139a02dae55104f62d33aa00a019d2ccc2089c70822bbbe8c42a\
    de189e43118dd5315058e5b2a44cc5a1ec2d3371c69899e376eb4c657da6c58630a2e0b0f462\
    74e9be211f22e335ab9eb8251fe246e150c1c3e2e7f6d105178dfe4b738c2a05039b067b5a1e\
    c06cafd7f96920ed5fc815796d4a829e9769bc3be92bd016482fb2a116cae7985a5134bc82a0\
    5e87135da3a6902ae16035a1949bb2e10056f1906a0bcc2d89cd5280a49421d9b48d2d5b0ba6\
    ebebf3b99a960b3b999f15c513ec01cf1b15c61add3dbc2f94310c440e87df9bd0be0718a6c0\
    2b786b3b5b8958741644152a151ece78cbfe2b11de6e589efd7b3d475487dd4602e0590609f2\
    a94f71eaad9f7d0f9817a1c44c1af62be4f0854e651e3dd279d69feeae278fe1325fe41eddd2\
    f76b0b5d0c35db4f1ac566ae3a7808585e50187f0e663e119bd3af091f851bb47f6343d2aa1c\
    d1e804ac5fdc6450027401b821f0383b5478afb5f724e2e75b388c157faf4e49ae58b52c68fa\
    01fc1fa1768de5f18f";

fn decode_hex(value: &str) -> Vec<u8> {
    hex::decode(value).expect("valid hex")
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn sender() -> (Did, SigningKey, EncryptionKey, Document) {
    let ipns = ipns_from_secret(SENDER_IPNS_SEED).expect("sender ipns");
    let did = Did::new_identity(ipns.as_str()).expect("sender did");
    let base = did.base_id();
    let signing_key = SigningKey::from_private_key_bytes(
        Did::new_url(&ipns, Some("signing")).expect("signing did"),
        SENDER_SIGNING_SEED,
    )
    .expect("signing key");
    let encryption_key = EncryptionKey::from_private_key_bytes(
        Did::new_url(&ipns, Some("encryption")).expect("encryption did"),
        SENDER_ENCRYPTION_SEED,
    )
    .expect("encryption key");

    let mut document = Document::new(&did, &did);
    document.created_at = TIMESTAMP.to_string();
    document.updated_at = TIMESTAMP.to_string();
    let vm_signing = VerificationMethod::new(
        &base,
        &base,
        signing_key.key_type.clone(),
        "signing",
        signing_key.public_key_multibase.clone(),
    )
    .expect("signing vm");
    let vm_encryption = VerificationMethod::new(
        &base,
        &base,
        encryption_key.key_type.clone(),
        "encryption",
        encryption_key.public_key_multibase.clone(),
    )
    .expect("encryption vm");
    document.verification_method.push(vm_signing.clone());
    document.verification_method.push(vm_encryption);
    document.assertion_method.push(vm_signing.id.clone());
    document.key_agreement.push(format!("{base}#encryption"));
    document
        .sign(&signing_key, &vm_signing)
        .expect("document proof");

    (did, signing_key, encryption_key, document)
}

#[test]
fn did_document_matches_vector() {
    let (did, signing_key, encryption_key, mut document) = sender();

    assert_eq!(did.base_id(), SENDER_DID);
    assert_eq!(signing_key.public_key_multibase, SIGNING_KEY_MULTIBASE);
    assert_eq!(
        encryption_key.public_key_multibase,
        ENCRYPTION_KEY_MULTIBASE
    );

    let payload = document.payload_bytes().expect("payload bytes");
    assert_eq!(payload.len(), PAYLOAD_LEN);
    assert_eq!(
        bytes_to_hex(&document.payload_hash().expect("payload hash")),
        PAYLOAD_BLAKE3
    );

    let signing_input = document.signing_input().expect("signing input");
    assert_eq!(signing_input.len(), DOCUMENT_SIGNING_INPUT_LEN);
    assert!(signing_input.starts_with(DOCUMENT_SIGNING_DOMAIN));
    assert_eq!(
        &signing_input[DOCUMENT_SIGNING_DOMAIN.len()..],
        payload.as_slice()
    );

    document.proof.proof_value = PROOF_VALUE.to_string();
    document.verify().expect("pinned proof verifies");
}

#[test]
fn signed_message_matches_vector() {
    let (_, signing_key, _, document) = sender();
    let mut message = Message::new(
        format!("{SENDER_DID}#alice"),
        format!("{RECIPIENT_DID}#inbox"),
        "application/vnd.ma.message",
        "text/plain",
        b"hello",
        &signing_key,
    )
    .expect("message");
    assert_eq!(message.protocol, PROTOCOL);
    message.id = MESSAGE_ID.to_string();
    message.created_at = MESSAGE_CREATED_AT;
    message.exp = MESSAGE_EXP;
    message.sign(&signing_key).expect("message signature");

    assert_eq!(bytes_to_hex(&message.content), MESSAGE_CONTENT);
    assert_eq!(
        bytes_to_hex(&message.headers().content_hash),
        MESSAGE_CONTENT_HASH
    );
    let unsigned_headers = message.unsigned_headers_cbor().expect("headers");
    assert_eq!(bytes_to_hex(&unsigned_headers), UNSIGNED_HEADERS_CBOR);

    let signing_input = message.signing_input().expect("signing input");
    assert_eq!(signing_input.len(), MESSAGE_SIGNING_INPUT_LEN);
    assert!(signing_input.starts_with(MESSAGE_SIGNING_DOMAIN));
    assert_eq!(
        &signing_input[MESSAGE_SIGNING_DOMAIN.len()..],
        unsigned_headers.as_slice()
    );

    message.signature = decode_hex(MESSAGE_SIGNATURE);
    message
        .verify_with_document(&document)
        .expect("pinned signature verifies");
}

#[test]
fn envelope_matches_vector() {
    let (_, _, _, document) = sender();
    let recipient_ipns = ipns_from_secret(RECIPIENT_IPNS_SEED).expect("recipient ipns");
    assert_eq!(
        Did::new_identity(recipient_ipns.as_str())
            .expect("recipient did")
            .base_id(),
        RECIPIENT_DID
    );
    let recipient_encryption = EncryptionKey::from_private_key_bytes(
        Did::new_url(&recipient_ipns, Some("encryption")).expect("recipient encryption did"),
        RECIPIENT_ENCRYPTION_SEED,
    )
    .expect("recipient encryption key");

    let envelope = Envelope {
        ml_kem_ciphertext: decode_hex(ML_KEM_CIPHERTEXT),
        encrypted_content: decode_hex(ENCRYPTED_CONTENT),
        encrypted_headers: decode_hex(ENCRYPTED_HEADERS),
    };
    let opened = envelope
        .open(&recipient_encryption, &document)
        .expect("pinned envelope opens");

    assert_eq!(opened.protocol, PROTOCOL);
    assert_eq!(opened.id, ENVELOPE_MESSAGE_ID);
    assert_eq!(opened.created_at, ENVELOPE_CREATED_AT);
    assert_eq!(opened.exp, ENVELOPE_EXP);
    assert_eq!(opened.from, format!("{SENDER_DID}#alice"));
    assert_eq!(opened.to, format!("{RECIPIENT_DID}#inbox"));
    assert_eq!(opened.content_type, "text/plain");
    assert_eq!(bytes_to_hex(&opened.content), MESSAGE_CONTENT);
    assert_eq!(opened.payload(), b"hello");
}
