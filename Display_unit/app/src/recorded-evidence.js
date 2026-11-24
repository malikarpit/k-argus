/* Generated from pinned D25/M1, D26/M1, D06/M3, D07/M3, D17/M1, D12/M2 and ARM64 custody sources by npm run preview. */
export const RECORDED_EVIDENCE = {
  "scope": "D26/M1",
  "source": "RECORDED_NATIVE",
  "packetSha256": "cba032c7951555f5904cdb791478814dd6d5734cd69fdcdc3bf88898d3605d2b",
  "packetBytes": 5908,
  "manifestSha256": "6fd60aed201cc34dc24f35e8a876179f9f4f6a40df1c272a052e547b6c9df75e",
  "receiptUtc": "2026-11-15T18:22:46.978172+00:00",
  "topology": {
    "nodes": 1,
    "kernels": 1
  },
  "demoReadiness": "NOT_ASSESSED",
  "researchValidity": "PENDING",
  "cases": [
    {
      "scenario": "missing-proof",
      "runId": "f97ccb796cae435a9bbeb725355908db",
      "targetReference": "346dc999be97db124b175927fa67904609dd68c0c694dac4906f5ea9cea732d7",
      "leaseMs": 100,
      "stageFailures": 0,
      "aborts": 0,
      "outcome": "REJECTED_PRESENTER_MISMATCH",
      "observation": {
        "runId": "f97ccb796cae435a9bbeb725355908db",
        "targetReference": "346dc999be97db124b175927fa67904609dd68c0c694dac4906f5ea9cea732d7",
        "kind": "SAMPLED_UNFROZEN",
        "windowNs": "100819667"
      },
      "eventLoss": "UNKNOWN",
      "cleanup": "VERIFIED_RESTORED",
      "decisionReceipt": {
        "scope": "D25/M1",
        "runId": "f97ccb796cae435a9bbeb725355908db",
        "targetReference": "346dc999be97db124b175927fa67904609dd68c0c694dac4906f5ea9cea732d7",
        "verificationSha256": "8a17982c7894fe4fb878f576c56e0a41a31aaeb34bfb7aa61a0746153aed6ac7",
        "targetVerdict": "RejectedPresenterMismatch"
      }
    },
    {
      "scenario": "normal",
      "runId": "0ae601b12af443d884b6b84765fd0435",
      "targetReference": "4efee8aef64b415e501575ed1aa18a5ba56f26dd730671f3b4dec350157ec16e",
      "leaseMs": 100,
      "stageFailures": 0,
      "aborts": 0,
      "outcome": "ADMITTED_AND_ENFORCED",
      "observation": {
        "runId": "0ae601b12af443d884b6b84765fd0435",
        "targetReference": "4efee8aef64b415e501575ed1aa18a5ba56f26dd730671f3b4dec350157ec16e",
        "kind": "FREEZE_AND_SAME_INCARNATION_THAW",
        "recoveryTargetReference": "4efee8aef64b415e501575ed1aa18a5ba56f26dd730671f3b4dec350157ec16e",
        "targetHeartbeat": [
          "2",
          "3"
        ],
        "bystanderHeartbeat": [
          "107",
          "122"
        ]
      },
      "eventLoss": "UNKNOWN",
      "cleanup": "VERIFIED_RESTORED",
      "decisionReceipt": {
        "scope": "D25/M1",
        "runId": "0ae601b12af443d884b6b84765fd0435",
        "targetReference": "4efee8aef64b415e501575ed1aa18a5ba56f26dd730671f3b4dec350157ec16e",
        "verificationSha256": "8a17982c7894fe4fb878f576c56e0a41a31aaeb34bfb7aa61a0746153aed6ac7",
        "targetVerdict": "AdmittedAndEnforced",
        "recoveryStatus": "FullyThawed",
        "reportedActuationNs": "3321417"
      }
    }
  ],
  "windowUtc": {
    "start": "2026-11-15T18:13:44.612859+00:00",
    "end": "2026-11-15T18:14:12.961514+00:00"
  }
};
export const FLEET_CAPTURE = {
  "scope": "D07/M3",
  "verificationSha256": "57745945bc1f5dd72e32917b50aa30f4f54a6fea9a60f828aed14e3a4d180332",
  "receiptUtc": "2026-11-17T18:53:00.644728+00:00",
  "runs": {
    "nominal": {
      "runId": "435a190df487449dbc50e7c9d7aaa65d",
      "kernels": [
        {
          "id": "a",
          "kernelDrops": 0,
          "routedLoss": 0,
          "kernelReceived": 5309,
          "brokerValidated": 120,
          "brokerRejected": 5189,
          "nodes": [
            {
              "id": 1,
              "signed": 24,
              "admitted": 24,
              "gaps": 0,
              "sourceHealth": "COMPLETE",
              "burstOperations": 0
            },
            {
              "id": 2,
              "signed": 24,
              "admitted": 24,
              "gaps": 0,
              "sourceHealth": "COMPLETE",
              "burstOperations": 0
            },
            {
              "id": 3,
              "signed": 24,
              "admitted": 24,
              "gaps": 0,
              "sourceHealth": "COMPLETE",
              "burstOperations": 0
            },
            {
              "id": 4,
              "signed": 24,
              "admitted": 24,
              "gaps": 0,
              "sourceHealth": "COMPLETE",
              "burstOperations": 0
            },
            {
              "id": 5,
              "signed": 24,
              "admitted": 24,
              "gaps": 0,
              "sourceHealth": "COMPLETE",
              "burstOperations": 0
            }
          ]
        },
        {
          "id": "b",
          "kernelDrops": 0,
          "routedLoss": 0,
          "kernelReceived": 4669,
          "brokerValidated": 120,
          "brokerRejected": 4549,
          "nodes": [
            {
              "id": 6,
              "signed": 24,
              "admitted": 24,
              "gaps": 0,
              "sourceHealth": "COMPLETE",
              "burstOperations": 0
            },
            {
              "id": 7,
              "signed": 24,
              "admitted": 24,
              "gaps": 0,
              "sourceHealth": "COMPLETE",
              "burstOperations": 0
            },
            {
              "id": 8,
              "signed": 24,
              "admitted": 24,
              "gaps": 0,
              "sourceHealth": "COMPLETE",
              "burstOperations": 0
            },
            {
              "id": 9,
              "signed": 24,
              "admitted": 24,
              "gaps": 0,
              "sourceHealth": "COMPLETE",
              "burstOperations": 0
            },
            {
              "id": 10,
              "signed": 24,
              "admitted": 24,
              "gaps": 0,
              "sourceHealth": "COMPLETE",
              "burstOperations": 0
            }
          ]
        }
      ]
    },
    "burst": {
      "runId": "ca0132b143bf4091b08564a99a59ee4a",
      "kernels": [
        {
          "id": "a",
          "kernelDrops": 0,
          "routedLoss": 106,
          "kernelReceived": 6471,
          "brokerValidated": 760,
          "brokerRejected": 5711,
          "nodes": [
            {
              "id": 1,
              "signed": 152,
              "admitted": 108,
              "gaps": 44,
              "sourceHealth": "DEGRADED",
              "burstOperations": 128
            },
            {
              "id": 2,
              "signed": 152,
              "admitted": 152,
              "gaps": 0,
              "sourceHealth": "COMPLETE",
              "burstOperations": 128
            },
            {
              "id": 3,
              "signed": 152,
              "admitted": 152,
              "gaps": 0,
              "sourceHealth": "COMPLETE",
              "burstOperations": 128
            },
            {
              "id": 4,
              "signed": 152,
              "admitted": 126,
              "gaps": 26,
              "sourceHealth": "DEGRADED",
              "burstOperations": 128
            },
            {
              "id": 5,
              "signed": 152,
              "admitted": 116,
              "gaps": 36,
              "sourceHealth": "DEGRADED",
              "burstOperations": 128
            }
          ]
        },
        {
          "id": "b",
          "kernelDrops": 0,
          "routedLoss": 106,
          "kernelReceived": 5834,
          "brokerValidated": 760,
          "brokerRejected": 5074,
          "nodes": [
            {
              "id": 6,
              "signed": 152,
              "admitted": 142,
              "gaps": 10,
              "sourceHealth": "DEGRADED",
              "burstOperations": 128
            },
            {
              "id": 7,
              "signed": 152,
              "admitted": 116,
              "gaps": 36,
              "sourceHealth": "DEGRADED",
              "burstOperations": 128
            },
            {
              "id": 8,
              "signed": 152,
              "admitted": 141,
              "gaps": 11,
              "sourceHealth": "DEGRADED",
              "burstOperations": 128
            },
            {
              "id": 9,
              "signed": 152,
              "admitted": 128,
              "gaps": 24,
              "sourceHealth": "DEGRADED",
              "burstOperations": 128
            },
            {
              "id": 10,
              "signed": 152,
              "admitted": 127,
              "gaps": 25,
              "sourceHealth": "DEGRADED",
              "burstOperations": 128
            }
          ]
        }
      ]
    }
  }
};
export const OBSERVATION_CAPTURE = {
  "scope": "D06/M3",
  "verificationSha256": "06a31ce750ab314ae0f33127be74366acbaca047e30defc762a03941bf50047a",
  "nodes": [
    {
      "id": 1,
      "signedObservations": 24,
      "cases": [
        {
          "id": "parent_exec",
          "expected": 1,
          "signed": 1,
          "references": [
            "71a4bfe3f3faca4f08a19cee109818f9963789af736dbe7bca0480280572bd1b"
          ]
        },
        {
          "id": "child_exec",
          "expected": 1,
          "signed": 1,
          "references": [
            "fddb369605ab06f96340d67504140ebbcc3cd495fbd99acb204364bc012a4f5c"
          ]
        },
        {
          "id": "fixture_file",
          "expected": 1,
          "signed": 1,
          "references": [
            "6b04db8cef0e921e53ee44e39387d5a0312f2abd73f09c95c898b8755cf6d944"
          ]
        },
        {
          "id": "fixture_mapping",
          "expected": 1,
          "signed": 1,
          "references": [
            "5ee1940db04431d8e6b865e737407b04c0511b8d0532f0be58006f0e7396bdca"
          ]
        },
        {
          "id": "anonymous_mapping",
          "expected": 1,
          "signed": 1,
          "references": [
            "dc1adf27875393c88ec982089ba0f33d13a8ed3f364d294a1124eb4f7f936a1b"
          ]
        },
        {
          "id": "non_executable_mapping_filtered",
          "expected": 0,
          "signed": 0,
          "references": []
        },
        {
          "id": "loopback_attempts",
          "expected": 2,
          "signed": 2,
          "references": [
            "16200c4f7892bbc36eed2ec8e9fa419a49a1c9a460e86860c4e8467dd78b5eb0",
            "78ca27bd5f8e6c2bf7db23a441ead6331101a6a0b1de2779582fbe19255bd5c7"
          ]
        },
        {
          "id": "fork",
          "expected": 1,
          "signed": 1,
          "references": [
            "1a207d2ef19c7a7a1ba6ebcb6f9f7cd28156db72998896ada714d3485ef58cd7"
          ]
        },
        {
          "id": "parent_exit",
          "expected": 1,
          "signed": 1,
          "references": [
            "9048577045583f0540c2c8b157828189a1a5b790a0c16726a54c709a2f8c71de"
          ]
        },
        {
          "id": "child_exit",
          "expected": 1,
          "signed": 1,
          "references": [
            "b485827f346eea8082a30b11b45c7787ef8eb80769f43dde5dca80c045a69752"
          ]
        }
      ]
    },
    {
      "id": 2,
      "signedObservations": 24,
      "cases": [
        {
          "id": "parent_exec",
          "expected": 1,
          "signed": 1,
          "references": [
            "ec042a538d5e8b8bee1a556497608ffc4f808ae34721075c25096bdc1453c710"
          ]
        },
        {
          "id": "child_exec",
          "expected": 1,
          "signed": 1,
          "references": [
            "d1f8d9610fcb447773f4014c29465ade9d23aef2cfc810bcb20fdae21cf7b805"
          ]
        },
        {
          "id": "fixture_file",
          "expected": 1,
          "signed": 1,
          "references": [
            "f2c0eac902a549ca6268a8773dd61c66fdf43db36ce6983866db22b9bb04830a"
          ]
        },
        {
          "id": "fixture_mapping",
          "expected": 1,
          "signed": 1,
          "references": [
            "055c42b7117072ca4fe09f3fe34ae5d6c661caf887dada6eefde50ee30a967a9"
          ]
        },
        {
          "id": "anonymous_mapping",
          "expected": 1,
          "signed": 1,
          "references": [
            "cc367ed394adcc249cfea34e4097f8f8a7b42ef3ac55c2fbf52a75ba0429d0d0"
          ]
        },
        {
          "id": "non_executable_mapping_filtered",
          "expected": 0,
          "signed": 0,
          "references": []
        },
        {
          "id": "loopback_attempts",
          "expected": 2,
          "signed": 2,
          "references": [
            "492d927837b378536cf918f65e7e8d474e8966f98e8405c176a2d7c569f627a7",
            "90b3c12d02212c966a0941bdafaf2016372364ab04352434c7d5560b335a294e"
          ]
        },
        {
          "id": "fork",
          "expected": 1,
          "signed": 1,
          "references": [
            "1cf915b5d07f597368029c6860c5e00770fce68f721effcff5597fa5a0e07354"
          ]
        },
        {
          "id": "parent_exit",
          "expected": 1,
          "signed": 1,
          "references": [
            "7fe4e36ecf98f0d535b22231fc0cdc81a49ea49ded45dbab1a30363737e3c724"
          ]
        },
        {
          "id": "child_exit",
          "expected": 1,
          "signed": 1,
          "references": [
            "4c0895f77d81877daf6f8f2ebcee1cae2912cf79aeb243783bfaadc479296188"
          ]
        }
      ]
    },
    {
      "id": 3,
      "signedObservations": 24,
      "cases": [
        {
          "id": "parent_exec",
          "expected": 1,
          "signed": 1,
          "references": [
            "c3d494063627f16e6399c77e00156a5af0c95ce9523ce15823e1a734f8196917"
          ]
        },
        {
          "id": "child_exec",
          "expected": 1,
          "signed": 1,
          "references": [
            "17d41120e2cc557c8eed50cd5ee27cc75f5dfdf9b1cef3350d134a8f028d8f7a"
          ]
        },
        {
          "id": "fixture_file",
          "expected": 1,
          "signed": 1,
          "references": [
            "dd2e7fa0e6c477149fc75100c28ae58a3228acb2f5125a33a58426747ed435a2"
          ]
        },
        {
          "id": "fixture_mapping",
          "expected": 1,
          "signed": 1,
          "references": [
            "00661a05cc76cc54baf767af290ddcbeebcef9c87f009d25826718f38bf7d388"
          ]
        },
        {
          "id": "anonymous_mapping",
          "expected": 1,
          "signed": 1,
          "references": [
            "19f501a53dd5ee72308f98584b19d05b33f45f148d9ede5f994cd5d860ccae21"
          ]
        },
        {
          "id": "non_executable_mapping_filtered",
          "expected": 0,
          "signed": 0,
          "references": []
        },
        {
          "id": "loopback_attempts",
          "expected": 2,
          "signed": 2,
          "references": [
            "c906069cf28b80cf18e34e3a29ebec0f0d69ce509adcc94939a430a2db6b4682",
            "46ef5f730b03a4b901c5764e58bd7cc1b1f017e883831d52fd620528a3209865"
          ]
        },
        {
          "id": "fork",
          "expected": 1,
          "signed": 1,
          "references": [
            "1991cee55bd184b60a4947537291b6996939681a10a2344eae0da6232bb66966"
          ]
        },
        {
          "id": "parent_exit",
          "expected": 1,
          "signed": 1,
          "references": [
            "5a8706574001e3a86e71762e2f94bfc093e614b1bc60c6646d802ffa16627d62"
          ]
        },
        {
          "id": "child_exit",
          "expected": 1,
          "signed": 1,
          "references": [
            "5cf827dca2cc794627e2a9847a549a75a582ec2a08817ff6d0219eb2d519668c"
          ]
        }
      ]
    },
    {
      "id": 4,
      "signedObservations": 24,
      "cases": [
        {
          "id": "parent_exec",
          "expected": 1,
          "signed": 1,
          "references": [
            "24c5e46bac466196a95199eb751dc13fa4ad00e14660ebc6ec600f371e3165c2"
          ]
        },
        {
          "id": "child_exec",
          "expected": 1,
          "signed": 1,
          "references": [
            "42f221bf7f022d0add17437ee34de5656accb52209ddc20760a957dc20b67e33"
          ]
        },
        {
          "id": "fixture_file",
          "expected": 1,
          "signed": 1,
          "references": [
            "47f9349dc5d0f2f3cf8c08f91dbe182d3006ed5ab1afa619cfd842700a80bea8"
          ]
        },
        {
          "id": "fixture_mapping",
          "expected": 1,
          "signed": 1,
          "references": [
            "e3433c4464d9f49b5e11970ea33c574d6b53672f2f0456eff5863da89487220e"
          ]
        },
        {
          "id": "anonymous_mapping",
          "expected": 1,
          "signed": 1,
          "references": [
            "e0a6fe6d1c71c29536e47032103dad88225fec453904ad689b454d034117a605"
          ]
        },
        {
          "id": "non_executable_mapping_filtered",
          "expected": 0,
          "signed": 0,
          "references": []
        },
        {
          "id": "loopback_attempts",
          "expected": 2,
          "signed": 2,
          "references": [
            "bd9b359bfa837cfe51e3668b2d891bde38568303d804a870ff19eb53b14d4a03",
            "b510f382187afe22fd9f61243f851e58c8288cd34a25b15161e8b6ee53ebdced"
          ]
        },
        {
          "id": "fork",
          "expected": 1,
          "signed": 1,
          "references": [
            "40a125d01182a039139c1a3562dacfd9e3a0e6f68547c4f7b263932cbfe753d8"
          ]
        },
        {
          "id": "parent_exit",
          "expected": 1,
          "signed": 1,
          "references": [
            "1272b9979c51f43e165de34b6cafc65fb13a1de877d1dd14c9b6e469ca42441f"
          ]
        },
        {
          "id": "child_exit",
          "expected": 1,
          "signed": 1,
          "references": [
            "3849fd06395e9d2a1b74764de613f40bb35346eae5120a562b30de7706fc5fb0"
          ]
        }
      ]
    },
    {
      "id": 5,
      "signedObservations": 24,
      "cases": [
        {
          "id": "parent_exec",
          "expected": 1,
          "signed": 1,
          "references": [
            "9dfe90d57d03fad6d10c1b65efdcb1de058345d6dceb1da62479cfa84fc65321"
          ]
        },
        {
          "id": "child_exec",
          "expected": 1,
          "signed": 1,
          "references": [
            "a6a79593ba54128b041e479a3589ab51aef0c464d13ba2bd4e6a8291cb9b125e"
          ]
        },
        {
          "id": "fixture_file",
          "expected": 1,
          "signed": 1,
          "references": [
            "608fdfb4d0e1f3429dca30849ae7e365c3882e633cb3d17447d0448298dbf670"
          ]
        },
        {
          "id": "fixture_mapping",
          "expected": 1,
          "signed": 1,
          "references": [
            "d023db60e3fa49f12057b57552cf8e094ef5992b53e179228417dee7b55c4602"
          ]
        },
        {
          "id": "anonymous_mapping",
          "expected": 1,
          "signed": 1,
          "references": [
            "af5600b561f37b9a8f4c8ed9eb34e2eed893235fc43e777596b683b17552c20a"
          ]
        },
        {
          "id": "non_executable_mapping_filtered",
          "expected": 0,
          "signed": 0,
          "references": []
        },
        {
          "id": "loopback_attempts",
          "expected": 2,
          "signed": 2,
          "references": [
            "86a8d4ee7736169d9f2e367c167b401c012f74e9a6ece58d19df4a339db3c9ff",
            "7c6d6b8fc33311f225c2d2e17bd8aba4da58fb0ad50e95aedcb88d2bbe830481"
          ]
        },
        {
          "id": "fork",
          "expected": 1,
          "signed": 1,
          "references": [
            "a86772e527cd40256f44bf2d56db8739b91c85bd588bf65c760ba399367e0044"
          ]
        },
        {
          "id": "parent_exit",
          "expected": 1,
          "signed": 1,
          "references": [
            "0130a3b4b914b7a383bb282ca2816183485dd73b8e8a80c8968becfe19c7ab85"
          ]
        },
        {
          "id": "child_exit",
          "expected": 1,
          "signed": 1,
          "references": [
            "afa8824f042ce1f75d22f5bf77302292f1cf488f67ecefbf0f37ae1db3a8cbdd"
          ]
        }
      ]
    },
    {
      "id": 6,
      "signedObservations": 24,
      "cases": [
        {
          "id": "parent_exec",
          "expected": 1,
          "signed": 1,
          "references": [
            "7dcbd6b100caa269d03a1793e9e75ddc04c5fb3142847a9bda9b712401eaa8c9"
          ]
        },
        {
          "id": "child_exec",
          "expected": 1,
          "signed": 1,
          "references": [
            "39c855d316ff84fb900bf7eed950693898a134476c9f250c1d1ce5f7400ac226"
          ]
        },
        {
          "id": "fixture_file",
          "expected": 1,
          "signed": 1,
          "references": [
            "1c473a9fe3c1cd44ec933bf8831cde9fc907db369ddfc345e912a60c7852d60d"
          ]
        },
        {
          "id": "fixture_mapping",
          "expected": 1,
          "signed": 1,
          "references": [
            "f42559592bdf44feb8cfad8768caebaa12c807a6c1c5c1f60a7c8dbc741edc7d"
          ]
        },
        {
          "id": "anonymous_mapping",
          "expected": 1,
          "signed": 1,
          "references": [
            "bd661e309773ccee443d6a97ed19a2f8086e4591f08f25d8370f18fe2066c034"
          ]
        },
        {
          "id": "non_executable_mapping_filtered",
          "expected": 0,
          "signed": 0,
          "references": []
        },
        {
          "id": "loopback_attempts",
          "expected": 2,
          "signed": 2,
          "references": [
            "f0b8251d81919499a1ffdff48fcb9b5836bfea5bee5ffaaed9c65cae9aba1396",
            "7cc31cc3561600ea182578928c17730f038e69028e2d0ba64c6bd8e61cf22a33"
          ]
        },
        {
          "id": "fork",
          "expected": 1,
          "signed": 1,
          "references": [
            "b8a3e087fe823e01186596c0ae03b337ffdd34cd81e3ac0d37fd4c621414d151"
          ]
        },
        {
          "id": "parent_exit",
          "expected": 1,
          "signed": 1,
          "references": [
            "509cde6cb2728f7895b22c69aaae2af54a33100e750bc88b2d6c18ccb294ffb2"
          ]
        },
        {
          "id": "child_exit",
          "expected": 1,
          "signed": 1,
          "references": [
            "479f86b7f5152983614c64f1419f8a27253d24de64e565dc5b7329b0ed5d067a"
          ]
        }
      ]
    },
    {
      "id": 7,
      "signedObservations": 24,
      "cases": [
        {
          "id": "parent_exec",
          "expected": 1,
          "signed": 1,
          "references": [
            "d0b5a09952b56281a140e2b034833d2b557ae9d7c8a3c7f26f45af73de35c546"
          ]
        },
        {
          "id": "child_exec",
          "expected": 1,
          "signed": 1,
          "references": [
            "3eef214057c0e996f70e66dc850cc838d38956fa3f7a19569496f7bc3c511165"
          ]
        },
        {
          "id": "fixture_file",
          "expected": 1,
          "signed": 1,
          "references": [
            "42a8584e50defc72237fe6f91e871c1edc163b8b3bd83d4bf24b3cc28dec8651"
          ]
        },
        {
          "id": "fixture_mapping",
          "expected": 1,
          "signed": 1,
          "references": [
            "46301d8981af9e80769086f5df308960c9bbfbe96fc2a83a7f1f029849119a4b"
          ]
        },
        {
          "id": "anonymous_mapping",
          "expected": 1,
          "signed": 1,
          "references": [
            "baa56fdda9c5593a86594ca84c3843e493091a87c7b0a78f8540d48d1d13ee9d"
          ]
        },
        {
          "id": "non_executable_mapping_filtered",
          "expected": 0,
          "signed": 0,
          "references": []
        },
        {
          "id": "loopback_attempts",
          "expected": 2,
          "signed": 2,
          "references": [
            "f7e9e374759d9e3fbc5dbb89ee8d56c86924376afb3e7390735d8b7a5d498c01",
            "5a9cacf72f7a460378f816a54fb39b49e01e8991d7b8da4b0b90de6a25c6f260"
          ]
        },
        {
          "id": "fork",
          "expected": 1,
          "signed": 1,
          "references": [
            "1116f493e13cc4b5e225580f28d1731258f4473dbd76110055529f03b5bba701"
          ]
        },
        {
          "id": "parent_exit",
          "expected": 1,
          "signed": 1,
          "references": [
            "568cf3f441436242361b9ccc12929f0f4a386d1f01c47f231c9b1bde21af9847"
          ]
        },
        {
          "id": "child_exit",
          "expected": 1,
          "signed": 1,
          "references": [
            "b2172e362ad98deb65ef69b3886531df5f09b3b032c10e25b1e79d984a102f0a"
          ]
        }
      ]
    },
    {
      "id": 8,
      "signedObservations": 24,
      "cases": [
        {
          "id": "parent_exec",
          "expected": 1,
          "signed": 1,
          "references": [
            "fdb8a3426fe5f1bfec5b08e72f48c21fe3cc00768c9a0a526c34bfdb4a90fffc"
          ]
        },
        {
          "id": "child_exec",
          "expected": 1,
          "signed": 1,
          "references": [
            "630b3b2cd8f1da5af8fe21976eb34ea77876b2db38d4b0bb875c52ce2c5f9c89"
          ]
        },
        {
          "id": "fixture_file",
          "expected": 1,
          "signed": 1,
          "references": [
            "a95b4267660cd91e14299f7bb913ebe3388d55f68d461603b48e6e6ac356ee9f"
          ]
        },
        {
          "id": "fixture_mapping",
          "expected": 1,
          "signed": 1,
          "references": [
            "f44f42bafab21674cea3330b183405f7f644a430369fcf26334e1fcdc51c7ca9"
          ]
        },
        {
          "id": "anonymous_mapping",
          "expected": 1,
          "signed": 1,
          "references": [
            "da390bfc9b502ec6a008dbeb066b0d4e862300096a13a8aef11f619fad51a8e2"
          ]
        },
        {
          "id": "non_executable_mapping_filtered",
          "expected": 0,
          "signed": 0,
          "references": []
        },
        {
          "id": "loopback_attempts",
          "expected": 2,
          "signed": 2,
          "references": [
            "b5c131ced078f9c0848f8c86483d3142019d0d635d25a1a7e776bab883681bbc",
            "38dd59d9733236babf5aecac5ee5c2f55e74f526043be55abf3e4c5ed0dac735"
          ]
        },
        {
          "id": "fork",
          "expected": 1,
          "signed": 1,
          "references": [
            "aab9d1518a4e0fac95486ae0ec63daa92f958dff9f783914a18dd21b35507349"
          ]
        },
        {
          "id": "parent_exit",
          "expected": 1,
          "signed": 1,
          "references": [
            "cf1db00b9a5490c5c6a0fbcc98b49054198bbae3d6217fb4267238a7e3b83f4c"
          ]
        },
        {
          "id": "child_exit",
          "expected": 1,
          "signed": 1,
          "references": [
            "94b1df9e4bacdc97455e11940f4cc47e3b664a2f7452ea30a6716f49c7433756"
          ]
        }
      ]
    },
    {
      "id": 9,
      "signedObservations": 24,
      "cases": [
        {
          "id": "parent_exec",
          "expected": 1,
          "signed": 1,
          "references": [
            "ed3bacfe34ca431d9019f5d32de8a4f58737a51fc0c3b4237cb95c82d402dd99"
          ]
        },
        {
          "id": "child_exec",
          "expected": 1,
          "signed": 1,
          "references": [
            "a707f9a4ea1742a3a8e8fa3bfb457370c8eb43bffe82b706f95646a17c34b418"
          ]
        },
        {
          "id": "fixture_file",
          "expected": 1,
          "signed": 1,
          "references": [
            "557343e7a4c03a34e22ed3c94e08a30e309db41e847c69fbfebcac6b3746efb6"
          ]
        },
        {
          "id": "fixture_mapping",
          "expected": 1,
          "signed": 1,
          "references": [
            "fd67e332d58fa361410c3ea98aa25d41ec5697b80f320562d979f26e48ca79a7"
          ]
        },
        {
          "id": "anonymous_mapping",
          "expected": 1,
          "signed": 1,
          "references": [
            "54843c6a06a4ed87718eaee53bb22a797ff4d910c36932e4789093dc8bf8abbd"
          ]
        },
        {
          "id": "non_executable_mapping_filtered",
          "expected": 0,
          "signed": 0,
          "references": []
        },
        {
          "id": "loopback_attempts",
          "expected": 2,
          "signed": 2,
          "references": [
            "b02fb66ba5462e1480c70547bf7a1882b694d8c893ca3d0ebf87834bf079fc6b",
            "7925d796f38b8504a64ec729f263601a5c5318c5cc610778e69ecfae5731e1aa"
          ]
        },
        {
          "id": "fork",
          "expected": 1,
          "signed": 1,
          "references": [
            "b05a388f59d8738408ca4ed683d08256e3d0532eebf9be9df913a0b99c52d845"
          ]
        },
        {
          "id": "parent_exit",
          "expected": 1,
          "signed": 1,
          "references": [
            "abddac3182054bee413d0f063efd704638b0e135b344b86aaa2a6fe1d3551fc4"
          ]
        },
        {
          "id": "child_exit",
          "expected": 1,
          "signed": 1,
          "references": [
            "d8ef4d771deff54d304faeccded54d4930aeedff81ecc69a8aedaa1f678278d8"
          ]
        }
      ]
    },
    {
      "id": 10,
      "signedObservations": 24,
      "cases": [
        {
          "id": "parent_exec",
          "expected": 1,
          "signed": 1,
          "references": [
            "02563c67068d5656d8a635f9bbf6a466eda99b99970f3f512baab85b5e2641b6"
          ]
        },
        {
          "id": "child_exec",
          "expected": 1,
          "signed": 1,
          "references": [
            "968facb0437d73d760ae0d5224846f20e53d3caa04b81b1d62e7d1809ff8525c"
          ]
        },
        {
          "id": "fixture_file",
          "expected": 1,
          "signed": 1,
          "references": [
            "e11153a2bdd39c0c790fd8d9c44bf001847457f86adfb86bcf0f4828ec9506a4"
          ]
        },
        {
          "id": "fixture_mapping",
          "expected": 1,
          "signed": 1,
          "references": [
            "4de1978b2d183eaccc0b821bdb2c6229506fe142109f581b817b972ff0c69602"
          ]
        },
        {
          "id": "anonymous_mapping",
          "expected": 1,
          "signed": 1,
          "references": [
            "200eb47f9dee2449c412d59bcc12dff2e11e2a4b0104d0c6fcaea3cbbe5a9129"
          ]
        },
        {
          "id": "non_executable_mapping_filtered",
          "expected": 0,
          "signed": 0,
          "references": []
        },
        {
          "id": "loopback_attempts",
          "expected": 2,
          "signed": 2,
          "references": [
            "b07c4d891ffa885fa0a60e5be4a3a7e337f69e37eebf2ba0c7f0e5d00dfdfcbc",
            "d8139c2236e9c779bade0cf8fc7943925d2cf83834a8ee33cced94bf2648824c"
          ]
        },
        {
          "id": "fork",
          "expected": 1,
          "signed": 1,
          "references": [
            "39899cb06e790b36338895746a1af3f2d6f58646ca9d16e7d36fe6e2acbc6dfd"
          ]
        },
        {
          "id": "parent_exit",
          "expected": 1,
          "signed": 1,
          "references": [
            "4bba03f11d295bcfe3b13b494a54fda812c707a729d7dab42dc1092ba79ee637"
          ]
        },
        {
          "id": "child_exit",
          "expected": 1,
          "signed": 1,
          "references": [
            "6fba5939373cbe7325ac8dee5c54f97dc37afd646873bdaf694c7b5940a7c134"
          ]
        }
      ]
    }
  ],
  "unavailable": [
    "exec argv",
    "credential lifecycle producer",
    "verified fileless path fallback",
    "mmap range when ABI marks it unavailable"
  ]
};
export const ACTUATION_CAPTURE = {
  "scope": "D17/M1",
  "run": "89b6b47e343b4f629d6ac38cf25b8c0c",
  "verificationSha256": "8303101d4a1412f20838867ee4ce0142e1515c6c0d6515f5ba1112e2ab1b5cfe",
  "receiptUtc": "2026-11-15T14:02:56.157220+00:00",
  "spanNs": "3793232",
  "budgetNs": "2000000",
  "admissions": 1,
  "recoveries": 1,
  "proposalSha256": "38627a4112351464d7932425b305741c1f8c5e34e9dc5d2afb90a02ba74c6d0d",
  "custodyFrames": 4,
  "freshChallenges": 1,
  "authorityRefusals": 3,
  "freezerTransitions": [
    "0",
    "1",
    "0"
  ],
  "heartbeat": [
    "3",
    "4"
  ]
};
export const EVIDENCE_PATH_CAPTURE = {
  "scope": "D12/M2",
  "verificationSha256": "4a9fe8ee91a698a3e7a81dd9b2413033c19a800073bc0b69418b3005f525256f",
  "paths": {
    "a-to-b": {
      "from": "A",
      "to": "B",
      "process": "sleep",
      "revisionTimeNs": "64455385988",
      "windowUtc": {
        "start": "2026-11-17T06:19:35.149764+00:00",
        "end": "2026-11-17T06:20:51.745943+00:00"
      },
      "receiptUtc": "2026-11-17T06:28:07.322678+00:00",
      "eventReference": "3d674d56dba9d6a941c12b10e6908fa89d8618038dfbc68aaf7b1c5acf7c6b38",
      "processReference": "75f3d18c5a8d13bcd6df0bd7783c4f8ae4698a5beb05cb68e36f68f421a3f9d6",
      "envelopeSha256": "6ed647addacb8a2a18fb8556f29ae15364f1fe26163d58d970faf1f2d09dee9e",
      "workId": "9220c726e539c86e901c8db186b0b2d134b45fb16323083a89a516ba98db49e6",
      "requestSha256": "33d7ade4bb64c999dbeb5f710eafaa0b764106e9f42dbc11eaac6f92d14a0903",
      "ackReceiptSha256": "9d1e5cf5194525c3762f618082e282cfdca31c0780f52556055e10883d3170e0",
      "assessorReceiptSha256": "2c4eaf19a8d5771f7b05c843698cfc8389e37e886e4ebfeb05039b657299810d"
    },
    "b-to-a": {
      "from": "B",
      "to": "A",
      "process": "sleep",
      "revisionTimeNs": "56765769401",
      "windowUtc": {
        "start": "2026-11-17T06:19:35.149764+00:00",
        "end": "2026-11-17T06:20:51.745943+00:00"
      },
      "receiptUtc": "2026-11-17T06:28:07.322678+00:00",
      "eventReference": "10a31c87d349942f0e99b75e3b0be659e808bd7fbd819faa03eb4dda6670c935",
      "processReference": "55a68bcef23e1c2b9a0344ba28045ed30f9b570729a011211e23adac0d977ae2",
      "envelopeSha256": "c2f1f6df6d9d0ab7f07911ae8db814553a2f0d2ed29259fd4b4ebca2012af246",
      "workId": "c58baac6cccf8fa95a3b7d4040c518524644a602a3cc0b87f8e62c1e5522b0cc",
      "requestSha256": "dea3b5e4890c2430f9c8dcb82b6abcd399566f2fe39f7fa2ccc0dd945fe12ad6",
      "ackReceiptSha256": "8b843f3ff87d7c467109713122295a7b2d7c41acddbc9db9a8cdbe0096917d93",
      "assessorReceiptSha256": "124b22a8cd70e5e698b45e2447f5a5264772bb5c461b1e772ebe5fe52a492542"
    },
    "arm64-a-to-b": {
      "from": "A",
      "to": "B",
      "scope": "ARM64 · 22 November 2026",
      "title": "ARM64 exec evidence · Kernel A → B",
      "process": "sleep",
      "eventReference": "3ab0bbd71873f0f171ac629a248da9fd1f0cc68155b16d1a90488bac27089fc2",
      "envelopeSha256": "aad7c719b356c9f7af7b55b6f33b8ab4c9e5b33a3a592ec78b4bab7bfed1f9e5",
      "workId": "1efed337bafa483ed10d1a5cbac2a68c541e1aba99cc8b02e5cfb59765875f26",
      "requestSha256": "3412581f9505335a707826387ccce0fb5cd96b6822fa7a4670ffe2c4d0797650",
      "verificationSha256": "16cbd261e48e0fa66c0b1d5e1313cdb80b53f278c2ee0e553a65810e6701b93d",
      "ackReceiptSha256": "3f4e821b04df07299172c2f00bb344a1ac7ee022152d39ed17768c1b1dd47685",
      "assessorReceiptSha256": "041e944e3b3cc0d2ffcd46022c00494731b10baa792e51e08f79ce02a214d835",
      "runId": "a3a3a039d8864461893ca3ba7d23b2e3",
      "windowUtc": {
        "start": "2026-11-22T09:26:58.023980+00:00",
        "end": "2026-11-22T09:28:01.135716+00:00"
      }
    }
  }
};
