// Each rule in plain words, with the change that shuts the door in the example plan.
export const DOORS = {
  "PW-IAM-001": {
    name: "Front door",
    problem: "Anyone at all may take on this role.",
    who: "Every AWS account in the world is on the guest list, not only yours.",
    shut: "Name the accounts or services that need it.",
  },
  "PW-OIDC-001": {
    name: "Side entrance",
    problem: "GitHub passes aren’t checked for who they were made for.",
    who: "GitHub hands out passes for many services. This role accepts one meant for something else.",
    shut: "Accept only passes made out to AWS.",
  },
  "PW-OIDC-002": {
    name: "Delivery door",
    problem: "Any project in the company can deploy here.",
    who: "The rule ends in a star, so a forgotten test project gets the same access as the real one.",
    shut: "Name the one project and branch that may deploy.",
  },
  "PW-IAM-002": {
    name: "Store room",
    problem: "The key opens every storage room.",
    who: "A release tool that only needs to upload files can also read or delete all of them.",
    shut: "Allow two actions on one folder.",
  },
  "PW-CRED-001": {
    name: "Key under the mat",
    problem: "A permanent password is being made.",
    who: "It never expires. If it leaks into a chat or a public repository, whoever finds it can use it.",
    shut: "Don’t make one. Short-lived passes do the same work.",
  },
  "PW-NET-001": {
    name: "Garden gate",
    problem: "The remote login port faces the whole internet.",
    who: "Bots scan every address for port 22 and try passwords all day.",
    shut: "Let in only the office network.",
  },
};
