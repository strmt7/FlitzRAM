"""Original authored M1 synthetic controls from neutral prereg M0a only."""
from itertools import product
import hashlib
import unittest

import mixed_decimal_run as m

DIRECTED = (
    [15,"cycle","pure",15,"d245de8f862b8f166024c1c4e1a0ce41ec03c33dd9cd2d203487e8cef4b5a061",17,"976482b27196cfc2121b71eb411a694a59ff87585e55e7b943f1e1766fc1bd5c",0,1,1,81,79,False],
    [15,"cycle","prefix",16,"7f7461999f035bab7739b5f369b906cf0bb9857f05d95ab80a9aafc8ff6e2b6c",18,"d81f54d1dd8728d044c79265cf819a56725a0ab341ca1b9c9441ab7aaec521de",0,1,1,82,80,False],
    [15,"cycle","suffix",16,"925f3aee0bc74ce5da25b12e44c8339a6404b497c8a2c1288a677799552aa253",18,"7ecb5e9493dd39b6fd990040b54d6fb18f620e7d2805eff4223e9c053b174c66",0,1,1,82,80,False],
    [15,"cycle","middle",18,"86905ec1aafc821b046a00939fb63f2bd566e90608bb4f9fecc463e1aef6f775",20,"a77192ce7a7efb468731c21b31ece2d49befb33c2aba9587f7fb3de8597262ee",0,1,1,84,82,False],
    [15,"cycle","duplicate",32,"656d9c22a5d58ddc0f8f506fca5e7dd6468dd71d785f276da049fe9989ad9082",34,"436963aeee86852875fd19976b62383c2d15eca78b07c6731e6225ac3b801c83",0,1,1,98,96,False],
    [15,"nines","pure",15,"bd8de9eb0a19ec800f09ee15733f8b9d31ffdb41dd93f93b2c1373033a11b6ad",17,"191b2ab7c3c748fbd47dea0580d6fee7ea0e3bafd9d8eb311950930de39ff957",0,1,1,81,79,False],
    [15,"nines","prefix",16,"1e1a95bf5b9735cdaaa1d71969d3713b58bffedf6803501d8d6b130b7525e7e5",18,"7ea633db2519d1c1a94d36c190724b985f4a45e9f6c16a7d8eacd6e8b0c4ab2f",0,1,1,82,80,False],
    [15,"nines","suffix",16,"cc9d9bc13f99c4226fd6846b7c7be0b97150d6500774429c6e958332d57e8897",18,"d3c4c5eb4e4c1c6883ad990762cb661c49050f5742564c421f335ba5c743dbbb",0,1,1,82,80,False],
    [15,"nines","middle",18,"588fa62bf18c09e6d75120fc6a36bf47e26b9b8e493e9a3540242c9886d191f5",20,"996a0962b81b4d6df4621220d8288d126f1654dfe301198e1a59480de50f03ea",0,1,1,84,82,False],
    [15,"nines","duplicate",32,"403d7e732e9ad9a818028ca78227de0988ed86a8c2ed12a7bf622018393f7e5a",34,"45f27e2fc2099a09d45e38fff1441b0e22c9eb66793bd16c719b2e04395044cf",0,1,1,98,96,False],
    [16,"cycle","pure",16,"184aa46d813411727da0dc9e64186bb9907289b5aab4b320d26fff5ea45d8e3d",9,"978321810c4267645c456c04bf7d3bc8fcdcdd149ec2bc5de0415f4965d8e89a",1,0,1,73,80,True],
    [16,"cycle","prefix",17,"f9540c7f5e8131049eef299102681f2823e67152ddb761eccd09e7a7e23b9ef4",12,"77acb21ac887bb0811b08d2dc3bb7864137d9f59fc4e4181197a4b5432353fb1",1,1,2,76,81,True],
    [16,"cycle","suffix",17,"4fcead3d9f487f620a319cd700bd963ac59b9996b1b12e99f3e10b6a8cdfae00",12,"de4828daf311414645058e01a4b4abcb1d11e774021bf7173d0c2f715a6f1ff6",1,1,2,76,81,True],
    [16,"cycle","middle",19,"ba2c553af492d0ba28728e2f4cf013f1c0d81a8b1caea4e10ecb5853bd352496",16,"48924530e8ac027d05d78af79648baeb1d5bdcf3939fed7a5e8982be649110f2",1,2,3,80,83,True],
    [16,"cycle","duplicate",34,"744b4e7a89cc352a92d747584e02073be3a2b646ba3fdc594b06f693558c9ee9",22,"cfbf4c437b96e674ed9304f0c656743942a184034a16f654eae374814cd8fa2b",2,1,3,86,98,True],
    [16,"nines","pure",16,"0866a6eaea5cb085e4cf6ef19296bf19647552dd5f96f1e530db3ae61837efe7",9,"89c9cc34dad8e7ab969ecbbea8f75f904d7d2fcc744c4be22823fb05b70c4664",1,0,1,73,80,True],
    [16,"nines","prefix",17,"6f7ea9bd889cd5faa3f63188db3db98c50c39617df2d2e84050dea3eb3ff377e",12,"dedce1fb517abb772935f454428a1915cfaad4d3df9ffe8edeea1e2a71dc0ddb",1,1,2,76,81,True],
    [16,"nines","suffix",17,"5306b6510cc9e09468ba58cf80cd6caccf5abc60d293f7592e57b9cf60790874",12,"8e2e324ead63c82e2c755344ea6e3efc0a1094f6c1e17d0c378e395bd10ec8f6",1,1,2,76,81,True],
    [16,"nines","middle",19,"660abdbd1463c572bf3dc957d40fc62f52f27cd6399ae67a3d94286dbbc2f7c9",16,"5c89556fd93c2c001638a1c4e2e69e26fe67296a9b42d4697e1629b78bc8462f",1,2,3,80,83,True],
    [16,"nines","duplicate",34,"7844fa80a6f36b33df4ae4cc3e91b14ea4036a1e3764b1541546348678b360ec",22,"c0afdc7cd75e59dc29311d10548cad5f3e8f1ac599bee1f9b98e337686192f80",2,1,3,86,98,True],
    [17,"cycle","pure",17,"a1913f91b2ed28db4fdb22ef207ced8c943b0cef0ad8e0d8d72a3d778c077a9d",10,"c851ad29ba3b4fc21c044cca9c0f3a966cdbaae0117416a283dd1f6ab7f820af",1,0,1,74,81,True],
    [17,"cycle","prefix",18,"76e73ff2ac4fb32892106e57e9e87166147836dd54869228de9329b20ce22a96",13,"e14ac9a02f450a86ba4a13fca76143e91228b0f9081f1f32d11817fc829007fb",1,1,2,77,82,True],
    [17,"cycle","suffix",18,"23a426a0dd8e22151971051e2848461846429bf355e98aa64287e3b3c4cba950",13,"3fd84ff0f271b45954db2f08f1a41846ffcb675c02f74cb1c5121cad7ec89323",1,1,2,77,82,True],
    [17,"cycle","middle",20,"84d34ffdb87683726b9be91bfa9f818b1148f42d7704979f4ff3f8d76e383831",17,"da2e47d3e13f86304f6a668fb1a3f06a901fb41a671777692c60814756bcf090",1,2,3,81,84,True],
    [17,"cycle","duplicate",36,"6d3f5c906d6d36b4eb394ef92a1385203ce793fe29d71469c30170be4ae9dfe0",24,"148323d1a6d199c8a41305f623b91693418fa2bcaac5e07e3c43f61cdb489ebf",2,1,3,88,100,True],
    [17,"nines","pure",17,"083a97d21b14867c1c18ff86b0a4db07881e2368c2c76106180b84d123aa970e",10,"4aeb07f92e5dc66e34ab376648f81fd1c6934c62a68e99bb953f41602d440f5c",1,0,1,74,81,True],
    [17,"nines","prefix",18,"cf43a69f946fdb7c8266a8626139576c77b4cfbf45080a4084d9a543ad5d4ab0",13,"95e5df4d8be177aaf5c3a2e868fa5db7d373d049536b9fb4f32e832700726c4b",1,1,2,77,82,True],
    [17,"nines","suffix",18,"7617f6addbe5683fa156c5e0c4a71385a1a79ebed3ae8defd4cf73848494f036",13,"9f67946785af4b98ffcba3c99b1bc0675532017c6c3f20564e1e060395b06392",1,1,2,77,82,True],
    [17,"nines","middle",20,"1203586d4976687cb63f6995309d513be9bac3ace2b596fa1264cbdd5068c037",17,"35859e604f40aed5b0dfc9ce1b6b2a2649ea7dae183c1aee474fbf81a51b5562",1,2,3,81,84,True],
    [17,"nines","duplicate",36,"e00dcf0815ab4f9bbd31821f3c10f9f25e4cb07b77fcfdeb1bf78eb7db6cb88c",24,"6d4ef7194a7fd100050fa209f088d22cd81e9b7ef3bc8683c3c604d1d436c362",2,1,3,88,100,True],
    [30,"cycle","pure",30,"276fadfc9edc49f5f9af96d97636731def7525d4bfa16bc07699534873a474cc",15,"e31333e5bd2f9ba6d54e3c5d2acce50be2fe7bcbce888353ce7e4d36c3e9bdf1",1,0,1,79,94,True],
    [30,"cycle","prefix",31,"36bd03aac2c844a7e1c7ef9ed831ddd709fc37af3031dc0f915fa76d3bd57516",18,"2f5727018748f596dfae0924b396ee5d8620c0883b7bcaad12350219a77c75d5",1,1,2,82,95,True],
    [30,"cycle","suffix",31,"30b39a7d1ea60ce042b1158ce3756b0b3bb590993c4996b93538183537648dee",18,"988a33ecc201c6eee939d817b2b24a2b65741bb17792180b44651094df9ac978",1,1,2,82,95,True],
    [30,"cycle","middle",33,"759a1f7581fd1e44f4c1133a2d3ca6f65870785cb363e0b73bc45ebea71f3599",22,"c825e3143f8f5c2927e05a07450fb03fb8ba8e6c39e3f4c84a80abf986d20572",1,2,3,86,97,True],
    [30,"cycle","duplicate",62,"3d217b92625a13e5edd9015ae1b9ada16a749ecd11e2df60058a4adc38061890",34,"d2e829214a2f048071d2481e06056c1f206204f174527a659ab3afbac3c0dbbe",2,1,3,98,126,True],
    [30,"nines","pure",30,"af164103b451017dd35433726ee3ca788ca453bed1db1e5095937462b85fe5f2",15,"6f9c36e9106bd477aa8cc552351f2959be43bd7b4844802cb519a4fef0c07f43",1,0,1,79,94,True],
    [30,"nines","prefix",31,"d8108a797bd7529839f1d021cf75f928f15ba0adf094c1a1655c4e285b98fba0",18,"47aaee91041c8d51ecf94d238234477d5e83a2513e289e5767c185d76f0f8b52",1,1,2,82,95,True],
    [30,"nines","suffix",31,"673c0a91156efa45d63ad35d92f54c772ad9fbbff040d748c8797bd1982de5b4",18,"115196e35d7917bb575bb508b1a2cf8006409068b1d50ad7e414ee119a2e7def",1,1,2,82,95,True],
    [30,"nines","middle",33,"5f03aa105b39c826ea59e846c1f966711d8758c720272c09e18af47478d16d6b",22,"83f1256233ea0b48ec5361d329affec0318408f6d3e16687f2e4fecd3e72e9a0",1,2,3,86,97,True],
    [30,"nines","duplicate",62,"ee4a3547bd9741b0f1bc414044b64418ea705ffd612f0251f52e7a6218de1989",34,"eefb7b8b6afa9bb63ae30299760c7765ae73a93156967cf29ebe1648b529f398",2,1,3,98,126,True],
    [31,"cycle","pure",31,"4bc94f8385c5ee93f664f4886e0f880b25f6f6cba740ea8148029cae46c09aa4",15,"7b47023233ee2823305f922e91468731a1a1da83cab54856aac4b37da8ca32ff",1,0,1,79,95,True],
    [31,"cycle","prefix",32,"bd9059cfc084d764cca5eca4e0d8c85573508e514a0b82b62764e08678a2d7b7",18,"5c1cccebbdab2d487a8a1dfa500bbed2fa40bde622df24184d61a4c753148b85",1,1,2,82,96,True],
    [31,"cycle","suffix",32,"355bf55f712bb0050be5e9ddbc59d61bed18c5e0ca692d5924e4ec71146e5b88",18,"36e7a8efa56b642df9472fbff850514438c4b8cbda4ad45cbc36f857e51522a6",1,1,2,82,96,True],
    [31,"cycle","middle",34,"489a04b14ca2504edcea6324a8b3e9dfbaf4f6c7d3f2d82c8b6a33e3a9185a62",22,"ac61ea22cafe1d62bd735380a2fb69ef2b8b465c97102258f6fd922f3e7d7097",1,2,3,86,98,True],
    [31,"cycle","duplicate",64,"9cb207359dfc14a20a8689956b7a5e37b3ed30270fdb0ae6cfd0304a45b575ca",34,"94575d61cebc4e0046c913f4c81f77f2a9c742ba9e4065fce937d5eb2ca2e01a",2,1,3,98,128,True],
    [31,"nines","pure",31,"d771445c1014801c803e4187f1edf64a5e07e962b6852d21890627b86c08dade",15,"5e4c25d36b7d7e2890b4cacecd335c4c09b1b91370e348a6cdcd9bf8a99b3996",1,0,1,79,95,True],
    [31,"nines","prefix",32,"9d3e30d335838c8974c8b02ee012d96ddc453b6e8efee0de727b25370b1c0ffd",18,"e8e65ccd17ce961dd5095cc00b56caf813c75f2cab0464da8f53b3428a7d4a88",1,1,2,82,96,True],
    [31,"nines","suffix",32,"5acd204843e29beff6d2e5d5ae142fa2dc1bed231fd1a04306be767cd4431d7f",18,"0f255cda50cbc16aab409dfba37c69f0022353ea58d6667b87891de2cf3b7485",1,1,2,82,96,True],
    [31,"nines","middle",34,"c600a44199edc70e44bf904366ad18647ae2e3562d3ee34620d08272a25c4883",22,"261ee8f9d8aea030c81337cd1a6666eeb210b8b484596ece79a58dbb36b526ec",1,2,3,86,98,True],
    [31,"nines","duplicate",64,"049e4079a7e788eab7b03ba662a6a7da017fc3511d6bce70a29f2200c42def02",34,"176ba4ae7163a5a7feb79f4b2c0214612e8b11c82ee12bb9da8218a3ce27e4fe",2,1,3,98,128,True],
    [32,"cycle","pure",32,"861009ec4d599fab1f40abc76e6f89880cff5833c79c548c99f9045f191cd90b",16,"74004e64701758c69a9c7d7397efd3a9695fb88c8c1407ef283cc44de57e6f5f",1,0,1,80,96,True],
    [32,"cycle","prefix",33,"cceebbb4b03be2888baf2e1c9ba7f3262fb991fc21d06f97ceb4c39bbeae31b4",19,"50dfa660ffe82b7ef8d0bf45c6ca5a17cd2d1afcb7ef2bc65422ed93673c13a5",1,1,2,83,97,True],
    [32,"cycle","suffix",33,"a3fdc445d330fbb9f1014b967bc7aa15e0cfae39deb869819316d6d47baf49d1",19,"792d96cdc2ef985ba67fe480caccb45bcf214d77e48c26d74e852ce6520ce0f3",1,1,2,83,97,True],
    [32,"cycle","middle",35,"e620e55c3a664349122245f2b2f65fda1778ebded7de1d3cc3d103890b2183ef",23,"d89fff3ae71cf0cebc7937996e743e17273623cb78835fa4cade7cdab7acf3a0",1,2,3,87,99,True],
    [32,"cycle","duplicate",66,"dc4679e5b5e2076ab0273797bf495cbb998ea35a12f45bd2d81fd14677c1e940",36,"b64ac83ed58c7b6f585759a1d1b8ae6d2cc7735962dad87e8ac08831a3d0474d",2,1,3,100,130,True],
    [32,"nines","pure",32,"ff312f8e5727b446f64f30d17061f61363881caf0f6149605901a35f5cec8758",16,"d0580493995546c2acc1d363d7df1a760b5d1e99074bcb36f3ccf40a15cba447",1,0,1,80,96,True],
    [32,"nines","prefix",33,"6929bfedb9ab8ecfe5066ad09ae22b586175bcb0a6741f84bd621e49257dfd8e",19,"a998a9fabb8f8188f8701b85f7593c056698739a48e7a416502f87480f92cfa4",1,1,2,83,97,True],
    [32,"nines","suffix",33,"3519c3f2d923a7b79160acafa82f5059e2b73e8cdb825057e6ea560b69eb3406",19,"5ab2a41eaf2324bbdcf65c41420800ca6b61f0c06f075500977b8c8ee1c89905",1,1,2,83,97,True],
    [32,"nines","middle",35,"5886257d46c4a9eb7e7b6d0be9b32deb1eace505afaf5322f441dab105a813e9",23,"65f1873bb5cc17186819115f9c4194af0a00d2e3d16a77b91b1aabbbb2d49432",1,2,3,87,99,True],
    [32,"nines","duplicate",66,"539e2427c1bba7e14133039518fca4500e6f83f9f0397cd6a9816fc8649ae698",36,"8ae8f96531e54c615d1cbd42a6c6d68c3b6e36ba4a722f61d0b6d2d08d336884",2,1,3,100,130,True],
    [61,"cycle","pure",61,"4479dab395552c7a01190926e54af267c657d64e36bb7233ad36c22c2823aad8",28,"f2eff510448cc023701b6be7015f1680ef296bfc96d53ea28b252c15dcd5ee25",1,0,1,92,125,True],
    [61,"cycle","prefix",62,"295f4e78c4e0c827f031efc6ad11f8074d27e1c1023c1796e84dfe3afc65a935",31,"f6b2790b077c577332c340a450278aa1d3cc95d3c91fdcb52c169e34fda752c7",1,1,2,95,126,True],
    [61,"cycle","suffix",62,"77b039762259179095144ea8305d2e5fafd26a102d3ccc25797510476a89bb6e",31,"580c2b6cea41f31fcc02fcd581909a43c815fc07ed2dcf70ebacab855ddc13e1",1,1,2,95,126,True],
    [61,"cycle","middle",64,"4b0eca7371da535027bc2531ddd4c32f211575a8a2a9cb0017431c6ec36f7026",35,"ca02fcd51fe249de47113bc35cd597bc6de88cecdebeacb6cba8641fd41b0cf9",1,2,3,99,128,True],
    [61,"cycle","duplicate",124,"6ed02c7a62c6babd90a0196748e4ceb55edf32a265561c9cd652591ed9e49087",60,"0960fcdcf2f29105cb852adbae4056ab18dfe225fe7a58467bbc9406f5645bb7",2,1,3,124,188,True],
    [61,"nines","pure",61,"013a1997ea3e820fd2067752efbbe7309f92e9a5db983a0af587bf03cf92efab",28,"70c86d06070b119b33a7f7838f7113a57c4f26ccd49dafd3898f0c1b4fad48c7",1,0,1,92,125,True],
    [61,"nines","prefix",62,"f0429b381c0355271d88bc6ef0bdae46dd0276747ed8bdb8ccc683d8ded443ea",31,"da5ddaa8b18557e1742bdad1a83791c444621305a6344937cb314ab1b658af15",1,1,2,95,126,True],
    [61,"nines","suffix",62,"819cf8cead88e4498379f0eb37011834137674de548f21490688630423f1e416",31,"f07fb4d2cd14fc35c6f595aed1008b09ae94ee363a42fad18c465a03538d99f3",1,1,2,95,126,True],
    [61,"nines","middle",64,"3eaa5b93e68da5a70e8090d1f016af560d6413e6b4d0e59d30fadc9ab0a4ce55",35,"ce2387cac7c71b626eaa65fbf4fe2ce9f6342aee483b6897e780fc5bea670919",1,2,3,99,128,True],
    [61,"nines","duplicate",124,"e4e47facd02bbba90b1b6c43a62ee02b4a25eb4270898f055835d72ab2124896",60,"1cbb1ba33618d3f96da9eae3f881ef349b28db8e8b7f9dda227a247c3a1e4205",2,1,3,124,188,True],
    [62,"cycle","pure",62,"4c1ece5b167ee2bab7c76a3afe6c287d8e901362c676a20b5ae5450faa37382d",28,"ff2d59af5069e0616eae3c35cd3cddf9e6acd1169f1409173211e80404fec96e",1,0,1,92,126,True],
    [62,"cycle","prefix",63,"46aba132d267daf9ea585651e1c35ee83aebda6c3e461f006790411b14fa0cf5",31,"0b9587a4f37b494353da812d4252473d6b03dd5017a6502a1bc634a8ed8a0c46",1,1,2,95,127,True],
    [62,"cycle","suffix",63,"c4ef8de72e0a64df2958f41a722d8a33fb62eec7bb17cb2d6eb5122199cf9828",31,"5c9efc3188013846ab2bd95207aa585ce5ceb584b9e92b62f6bb6e26c1fa1204",1,1,2,95,127,True],
    [62,"cycle","middle",65,"03ed8d86bf26b7e79b1aa6d44fcfc58fe894b3407e1c6f1df50c47987ba318f9",35,"4d4ec1e27b0fef092d4fca721fe6a86bdcdcbbb115043091a3de68c81e649d58",1,2,3,99,129,True],
    [62,"cycle","duplicate",126,"5561dfecf58dde6e4f8036b43569be989bb0cfdf7057076222efc10093d13991",60,"6d48ccbd32f13f9c09642188e4e0b5e2a26e8f8d9c3b713f8a1340196b982322",2,1,3,124,190,True],
    [62,"nines","pure",62,"60566fa9d882e56c990e714db2d57ebba37eb57412ad9d4566e9714da0e94389",28,"31ec5737f0de7605cd87c7e6a4c849699e026213df963865bf8af2aa9c7c6ca2",1,0,1,92,126,True],
    [62,"nines","prefix",63,"1b2f02c179f62dba3328668dbc0daf5be7331022600f948e57ba846f826213dd",31,"624a9663a40885d9cd2e6264c0714fbce2a4c3343e7a5716c0925b9b37668424",1,1,2,95,127,True],
    [62,"nines","suffix",63,"31a3dafc1be9dd30dc672770346e9b3c1438eac490dda5dfd109866c711c5cf6",31,"1c71306e7a836a85e8567949a2288e30ca4efad52ac1990152ebb5ff9bc4206c",1,1,2,95,127,True],
    [62,"nines","middle",65,"442edbe3341b521bbb006e5294333a914896c1559768e57f53aa3a2fe0cc5e93",35,"d233e8cd68b318a6069a69b70a8122c9c16488d0374f1175056d1f7c672040fc",1,2,3,99,129,True],
    [62,"nines","duplicate",126,"90561b7005c3961f57fe6052327e51494d501e31948fc82075c66bdd01462bd0",60,"99a4c1a4d97df08afc3d23b93497a7e11c98bbb57bf3eb44539b2c275eeae1e6",2,1,3,124,190,True],
    [63,"cycle","pure",63,"074f6e9ac301d5d1b6df6f1dfb8c6f89c187ea945d352ce6a29279a9c630680b",29,"c6721364f84a2bde91423fad4b57c51295e83d49379a2b4e6cc3c8a91c2e9e33",1,0,1,93,127,True],
    [63,"cycle","prefix",64,"1d3947374bb906eb3552fc68a7690998a33e8396f05a97a96778de2c400916a6",32,"d262071419023fbb1110653d50b814571ebf15f6c5fc6304268158a883a0346a",1,1,2,96,128,True],
    [63,"cycle","suffix",64,"760114053008d67ce9c1e053c9cba503a79652683c649db2757e87c4c11478c4",32,"084454ad8b4887ef5310de327dc965ccecb0b79c4796417ef162de2041e40c30",1,1,2,96,128,True],
    [63,"cycle","middle",66,"ee3309ef86edb788a6df98b4721d2449365aa9cc79b17ee0fa5d98f1f8f9f73a",36,"c9259ab70200edee00233336e242c67b2f85f9cc0c9b6ea1125b2789d2572e20",1,2,3,100,130,True],
    [63,"cycle","duplicate",128,"1148c73294f6cf012d8736e7ae17914234b16c4aac75c06614f09661a699214b",62,"69a6121f91ce5285641992043e2f6396e267108ed287485de8726c7d98fb9906",2,1,3,126,192,True],
    [63,"nines","pure",63,"480e29227f57d7ec2d9284bac6bf14f940dbff957a6cbe3b474ffe789ac1c9b8",29,"205a6aef8a10f358edd9b4e93487a2c07b598e52ad3b440e90d380eb69e5e975",1,0,1,93,127,True],
    [63,"nines","prefix",64,"bd98f72af5b30e513627bb9c0189323890da5839bc886f2f38f5f6fdbc21ce01",32,"1c3b19ee8aca4ee39f6e06efcff6306337d423ad757ca1808890e0c80bef3bb4",1,1,2,96,128,True],
    [63,"nines","suffix",64,"670d82dec7bf4324194040468fec4fd0ace701310fbbaff247e1df397117467a",32,"d85955a9650949b1a732a7c6a8d25b9fa92664a8745bdd91276e99fbce62f6ee",1,1,2,96,128,True],
    [63,"nines","middle",66,"e7f7dbeb2af5b326e06d02abbc9f6c08d3fc24c0f2837657371c985d941d74b8",36,"0f691add5dcbf047e3128521f5cbfa5a68e86f6e04e96df36f7c1555fb2ead23",1,2,3,100,130,True],
    [63,"nines","duplicate",128,"febe7bf08aa158c037486b08f2ea9b4f6aca3b3a2202e8d858b4c0cc9fb23981",62,"f0c9cf4e4bdfac8978cdfc3286918eb5c1ee31d7c68a0069e983e09621045324",2,1,3,126,192,True],
)

LARGE = (
    ["zeros",1000000,"ba4b3010e2d91c08bd1987998d82b89b52ae1bdbc360f066607c7ee5a9c5830e",415327,"a538349e73e58443fb9e9fb49e17be95485ceb2bfd9273a600fce140fa795c02",1,0,1,415391],
    ["nines",1000000,"ffc6cf41d7dfce367b54c777bedaec25474691b7c67fe55022e586adf9e35f9c",415327,"8dd59d3d1875d7b65aee30e33bd9f4e7771bccd9bd9ee7a35fd97971c67c0a75",1,0,1,415391],
    ["alternating",1000000,"393c56b5595e47e3db761ef1f8b25c69966d65365969e1804a222c868f7ca150",415327,"c77595a68a8fbab0b3287633241519cfbf42284ac81a3d2757ca34e80ad76998",1,0,1,415391],
    ["max-fragmented",1000000,"4e524f90bde1c25ea116f89a29158ad283c3e98b1c61ba57c4b6d9518f2af8e8",705887,"c1eae310101cb83297281c07e385ec1303c5314b3d1f042e1c0d56e19625ebb5",58823,58824,117647,705951],
)

PRICES = (
    [1,1,82,79,"shorter","b53e8cf56abfd42220d89f56b42c78a79cc82e0383d21379c93a530296bf202a","ebbfff6a7fa3d0af9422842139a64aef18ab528e548611891751564d2ed26297"],
    [128,16384,16592,16592,"tie","fd7bd4c88bc0c9588f400f1ea212b82f549ecaf84846fab9ccc172042c20df81","c38f309a9c1c0cd82dd0333d4f2ba9c62e3bda21074d96b2fd3f3fccedd2249e"],
    [16384,16384,32848,32849,"larger","685edcfa4a8cc5afda4d1324bab4d78a16e5dba12e8410ef83f737987dfe2368","dcdc001a94a0e200b1ab05cce93038124e513d9546860ff88f65ac17a4f88d5b"],
)


ALPHABET = (0, 48, 57, 65, 255)


def strong(value):
    return hashlib.sha256(value).hexdigest()


def digits(n, pattern):
    if pattern == "nines":
        return b"9"*n
    if pattern == "cycle":
        return bytes(48+i%10 for i in range(n))
    if pattern == "zeros":
        return b"0"*n
    if pattern == "alternating":
        return b"01"*(n//2)
    raise AssertionError("fixed authored pattern")


def small_fixture(n, pattern, layout):
    d = digits(n, pattern)
    if layout == "pure":
        return d
    if layout == "prefix":
        return b"\0"+d
    if layout == "suffix":
        return d+b"\xff"
    if layout == "middle":
        return b"\0A"+d+b"\xff"
    if layout == "duplicate":
        return d+b"\0\xff"+d
    raise AssertionError("fixed authored layout")


def raw_frame(body):
    return m.wrap_private(0, body, body)


def radix_frame(body):
    return m.wrap_private(m.RADIX31_MODE, body, m.pack_radix31(body))


def literal(body):
    return b"\0"+m.length_bytes(len(body))+body


def packed(body):
    return b"\1"+m.length_bytes(len(body))+m.pack_radix31(body)


def independent_length(n):
    out = bytearray()
    while n >= 128:
        out.append((n % 128)+128)
        n //= 128
    out.append(n)
    return bytes(out)


def damaged(frame, offset, data):
    return frame[:offset]+data+frame[offset+len(data):]


class MixedDecimalControls(unittest.TestCase):
    def refusal(self, f, predicate):
        with self.assertRaisesRegex(m.Hold, "^"+predicate+"$"):
            f()

    def test_exhaustive_short_literal_only(self):
        count = 0
        for n in range(1, 7):
            for row in product(ALPHABET, repeat=n):
                body = bytes(row)
                packet, selected, records = m.pack_tokens(body)
                self.assertEqual((packet, selected, records),
                                 (bytes((0,n))+body,0,1))
                self.assertEqual(m.unpack_tokens(packet,n),body)
                self.assertIsNone(m.encode_mixed(body))
                count += 1
        self.assertEqual(count,19530)

    def test_directed_exact_threshold_and_geometry(self):
        count = 0
        for row in DIRECTED:
            n,pattern,layout,raw_bytes,raw_sha,token_bytes,token_sha,selected,literals,records,complete,raw_complete,offer = row
            body = small_fixture(n,pattern,layout)
            self.assertEqual((len(body),strong(body)),(raw_bytes,raw_sha))
            packet,actual_selected,actual_records = m.pack_tokens(body)
            self.assertEqual((len(packet),strong(packet),actual_selected,actual_records-actual_selected,
                              actual_records),(token_bytes,token_sha,selected,literals,records))
            self.assertEqual(m.unpack_tokens(packet,len(body)),body)
            incumbent = raw_frame(body)
            self.assertEqual(len(incumbent),raw_complete)
            candidate = m.encode_mixed(body)
            if offer:
                self.assertIsNotNone(candidate)
                self.assertEqual(len(candidate),complete)
                self.assertEqual(m.decode_private(candidate),body)
                self.assertTrue(len(candidate)<len(incumbent))
                self.assertEqual(m.synthetic_choose(body,incumbent),candidate)
                if layout=="pure":
                    decimal = radix_frame(body)
                    self.assertLess(len(decimal),len(candidate))
                    self.assertIs(m.synthetic_choose(body,decimal),decimal)
            else:
                self.assertIsNone(candidate)
                self.assertIs(m.synthetic_choose(body,incumbent),incumbent)
                self.refusal(lambda:m.unpack_tokens(packet,len(body),require_offer=True),
                             "MIXED_NO_OFFER")
            count += 1
        self.assertEqual(count,90)

    def test_full_max_and_fragmented(self):
        count = 0
        for pattern,raw_bytes,raw_sha,token_bytes,token_sha,selected,literals,records,complete in LARGE:
            if pattern=="max-fragmented":
                body = b"A"+(b"0123456789012345\xff"*58823)+b"X"*8
            else:
                body = digits(1_000_000,pattern)
            self.assertEqual((len(body),strong(body)),(raw_bytes,raw_sha))
            packet,p,r = m.pack_tokens(body)
            self.assertEqual((len(packet),strong(packet),p,r-p,r),(token_bytes,token_sha,selected,literals,records))
            self.assertEqual(m.unpack_tokens(packet,len(body),require_offer=True),body)
            candidate = m.encode_mixed(body)
            self.assertEqual(len(candidate),complete)
            self.assertEqual(m.decode_private(candidate),body)
            incumbent = raw_frame(body)
            if pattern=="max-fragmented":
                self.assertEqual((p,r),(m.MAX_PACKED,m.MAX_RECORDS))
                self.assertEqual(m.synthetic_choose(body,incumbent),candidate)
            else:
                decimal = radix_frame(body)
                self.assertEqual(len(decimal),415387)
                self.assertEqual(len(candidate),415391)
                self.assertIs(m.synthetic_choose(body,decimal),decimal)
            count += 1
        self.assertEqual(count,4)

    def test_exact_complete_price_strict_fallback(self):
        count = 0
        for prefix,suffix,raw_extent,candidate_extent,relation,raw_sha,token_sha in PRICES:
            body = b"A"*prefix+b"0123456789012345"+b"\xff"*suffix
            self.assertEqual(strong(body),raw_sha)
            packet,_,_ = m.pack_tokens(body)
            self.assertEqual(strong(packet),token_sha)
            incumbent = raw_frame(body)
            mixed = m.encode_mixed(body)
            self.assertEqual((len(incumbent),len(mixed)),(raw_extent,candidate_extent))
            chosen = m.synthetic_choose(body,incumbent)
            if relation=="shorter":
                self.assertEqual(chosen,mixed)
            else:
                self.assertIs(chosen,incumbent)
                self.assertEqual(relation,"tie" if len(mixed)==len(incumbent) else "larger")
            count += 1
        self.assertEqual(count,3)

    def test_uleb_all_critical_boundaries(self):
        cases = (1,15,16,17,127,128,129,16383,16384,16385,999999,1000000)
        for n in cases:
            raw = independent_length(n)
            self.assertEqual(m.length_bytes(n),raw)
            self.assertEqual(m.read_length(b"x"+raw+b"z",1),(n,1+len(raw)))
        self.assertEqual(len(cases),12)

    def test_hostile_token_lengths_and_tags(self):
        cases = (
            (b"\2\1A",1,"MIXED_TAG"),
            (b"\0\0A",1,"MIXED_LENGTH_RANGE"),
            (b"\0\x81\0A",1,"MIXED_LENGTH_NONCANONICAL"),
            (b"\0\x80\x81\0",128,"MIXED_LENGTH_NONCANONICAL"),
            (b"\0\x80\x80\x80",1,"MIXED_LENGTH_WIDTH"),
            (b"\0\x81\x80\x80\0",1,"MIXED_LENGTH_WIDTH"),
            (b"\0"+independent_length(1_000_001),1,"MIXED_LENGTH_RANGE"),
            (b"\0\2A",1,"MIXED_LOGICAL_REMAINING"),
            (b"\0\3AB",3,"MIXED_LITERAL_TRUNCATED"),
            (packed(b"0"*16)[:-1],16,"MIXED_PACKED_TRUNCATED"),
            (literal(b"A")+b"B",1,"MIXED_PACKET_TRAILING"),
            (packed(b"0"*16)+b"\0",16,"MIXED_PACKET_TRAILING"),
            (b"\0\x80",1,"MIXED_LENGTH_TRUNCATED"),
        )
        for packet,n,predicate in cases:
            self.refusal(lambda:m.unpack_tokens(packet,n),predicate)
        self.assertEqual(len(cases),13)

    def test_hostile_group_and_maximality(self):
        group = (10**16 << 2).to_bytes(7,"big")
        pad = bytearray(packed(b"0"*16))
        pad[-1] |= 1
        cases = (
            (b"\1\x10"+group,16,"RADIX31_GEOMETRY"),
            (bytes(pad),16,"RADIX31_GEOMETRY"),
            (b"\1\x0f"+m.pack_radix31(b"0"*15),15,"MIXED_PACKED_THRESHOLD"),
            (literal(b"0"*16),16,"MIXED_LITERAL_SELECTED_RUN"),
            (literal(b"A")+literal(b"B"),2,"MIXED_ADJACENT_TAG"),
            (packed(b"0"*16)+packed(b"9"*16),32,"MIXED_ADJACENT_TAG"),
            (literal(b"0")+packed(b"9"*16),17,"MIXED_LITERAL_JOIN_DIGIT"),
            (packed(b"9"*16)+literal(b"0"),17,"MIXED_LITERAL_JOIN_DIGIT"),
        )
        for packet,n,predicate in cases:
            self.refusal(lambda:m.unpack_tokens(packet,n),predicate)
        self.assertEqual(len(cases),8)

    def test_hostile_extent_caps_and_no_offer(self):
        self.refusal(lambda:m.record_budget(0,m.MAX_RECORDS+1),"MIXED_RECORD_CAP")
        self.refusal(lambda:m.record_budget(m.MAX_PACKED+1,m.MAX_PACKED+1),"MIXED_RECORD_CAP")
        self.refusal(lambda:m.pack_tokens(b""),"MIXED_RAW_EXTENT")
        self.refusal(lambda:m.pack_tokens(b"A"*(m.MAX_RAW+1)),"MIXED_RAW_EXTENT")
        self.refusal(lambda:m.decode_private(b""),"MIXED_FRAME_EXTENT")
        self.refusal(lambda:m.decode_private(m.wrap_private(m.MIXED_MODE,b"A",literal(b"A"))),
                     "MIXED_NO_OFFER")
        self.refusal(lambda:m.pack_radix31(b"A"),"RADIX31_GEOMETRY")
        self.refusal(lambda:m.unpack_tokens(b"A"*(m.MAX_TOKEN+1),1),"MIXED_TOKEN_CAP")

    def test_hostile_frame_header_and_exact_original(self):
        body = b"A"+b"0"*16+b"\xff"
        frame = m.encode_mixed(body)
        for offset,data,predicate in (
                (0,b"X","MIXED_FRAME_HEADER"),
                (8,b"\2","MIXED_FRAME_HEADER"),
                (9,b"\xff","MIXED_FRAME_MODE"),
                (10,b"\1","MIXED_FRAME_HEADER"),
                (16,bytes(8),"MIXED_RAW_EXTENT"),
                (24,bytes(8),"MIXED_FRAME_EXTENT"),
                (32,bytes((frame[32]^1,)),"MIXED_FRAME_DIGEST")):
            self.refusal(lambda:m.decode_private(damaged(frame,offset,data)),predicate)
        other = b"B"+body[1:]
        self.refusal(lambda:m.synthetic_choose(body,raw_frame(other)),"MIXED_ORIGINAL_MISMATCH")
        self.refusal(lambda:m.synthetic_choose(body,frame),"MIXED_INCUMBENT_MODE")
        self.refusal(lambda:m.decode_private(raw_frame(body)),"MIXED_FRAME_MODE")


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(MixedDecimalControls)
    if suite.countTestCases()!=9:
        raise SystemExit(78)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful() or result.testsRun!=9 or result.skipped:
        raise SystemExit(78)
    print("FLITZ_MIXED_DECIMAL_M1 PURE PASS short=19530 directed=90 max=4 price=3 uleb=12 hostile=39 stock=NO corpus=NO product=NO")
