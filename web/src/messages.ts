// Every string the login app and the console show people, in one place
// (DESIGN.md section 11: strings externalized from the start, English first).
//
// Plain strings, or functions where a value goes into the sentence or the
// wording depends on a number: a translation then owns its word order and
// plural forms. A translation is another object of type Messages, so it must
// supply every key with the same signature.
//
// Not here: messages from the login API (internal/login), which the pages show
// as the server wrote them, and the static text in each app's index.html.

const en = {
  brand: "Katra",

  common: {
    continue: "Continue",
    somethingWentWrong: "Something went wrong. Try again.",
  },

  api: {
    unreachable: "Katra can't be reached. Check your connection and try again.",
    unknownError: "Something went wrong. Try again in a moment.",
  },

  webauthn: {
    cancelled: "Cancelled.",
    cancelledTryAgain: "Cancelled. Try again when you're ready.",
    alreadyRegistered: "This device already holds a passkey for this account.",
    wrongOrigin: "Passkeys can't be used on this address.",
  },

  device: {
    browserOnOS: (browser: string, os: string) => `${browser} on ${os}`,
    unknown: "Unknown device",
  },

  time: {
    never: "never",
    justNow: "just now",
    minutesAgo: (n: number) => `${n} min ago`,
    hoursAgo: (n: number) => `${n} h ago`,
  },

  recoveryCodes: {
    title: "Save your recovery codes",
    lead: "If you lose your authenticator app, a recovery code and your password get you back in. This is the only time they're shown.",
    listLabel: "Recovery codes",
    copy: "Copy",
    copied: "Copied",
    download: "Download",
    fileName: "katra-recovery-codes.txt",
    fileText: (host: string, codes: string[]) => `Katra recovery codes (${host})\nEach code works once.\n\n${codes.join("\n")}\n`,
    saved: "I've saved these codes somewhere safe",
  },

  notFound: {
    title: "Page not found",
    body: "There's nothing here.",
    signInLink: "Go to sign in",
  },

  signIn: {
    title: "Sign in",
    lead: "Use the passkey on this device or your security key.",
    withPasskey: "Sign in with a passkey",
    orPassword: "or use your password",
    username: "Username",
    password: "Password",
    totpTitle: "Enter your code",
    totpLead: "Open your authenticator app and enter the 6-digit code for Katra.",
    totpLabel: "Code",
    totpPlaceholder: "123456",
    useRecoveryCode: "Lost your authenticator app? Use a recovery code",
    recoveryTitle: "Use a recovery code",
    recoveryLead: "Enter one of the recovery codes you saved. Each code works once.",
    recoveryLabel: "Recovery code",
    recoveryPlaceholder: "XXXX-XXXX-XXXX",
    useAuthenticatorApp: "Use your authenticator app instead",
    recoveryCodesLeft: (n: number) =>
      `You have ${n} recovery ${n === 1 ? "code" : "codes"} left. Make new ones from your account page.`,
    passkeyRequired: "The app you're signing in to needs a passkey. A password and code aren't enough for it.",
    hardwareRequired: "The app you're signing in to needs a security key your administrator approved. Use that key's passkey.",
    noPasskeySupport: "This browser can't use passkeys. Open this page in one that can.",
  },

  consent: {
    loading: "Loading…",
    title: (app: string) => `Allow ${app}?`,
    lead: (app: string) => `${app} would like to:`,
    scopes: {
      openid: "Know who you are",
      profile: "See your name and username",
      email: "See your email address",
      groups: "See the groups it's allowed to know about",
      offline_access: "Stay signed in when you're not using it",
    },
    scopeFallback: (scope: string) => `Use “${scope}”`,
    remember: "You won't be asked again unless it asks for more.",
    allow: "Allow",
    deny: "Don't allow",
  },

  deviceLogin: {
    loading: "Loading…",
    title: "Connect a device",
    lead: "Enter the code shown on your TV, computer or other device.",
    codeLabel: "Code",
    codePlaceholder: "XXXX-XXXX",
    invalidCode: "Enter the 8 letters your device shows, like BCDF-GHJK.",
    confirmTitle: (app: string) => `Allow ${app} on your device?`,
    confirmLead: (app: string) => `${app} would like to:`,
    checkCode: (code: string) => `Only approve if your device shows the code ${code}.`,
    approve: "Approve",
    deny: "Deny",
    approvedTitle: "Device connected",
    approvedLead: "You can go back to your device now.",
    deniedTitle: "Request denied",
    deniedLead: "The device wasn't given access. You can close this page.",
    refusedTitle: "This device can't be connected",
    another: "Enter another code",
  },

  authError: {
    title: "This sign-in can't continue",
    reasons: {
      invalid_request: "The app sent a sign-in request Katra couldn't read.",
      unknown_application: "The app you came from isn't set up to sign in here, or has been turned off.",
      not_launchable: "This app can't be opened from Katra: it may have been removed or turned off, or it isn't set up to start a sign-in from here.",
      invalid_redirect_uri: "The app you came from asked to return to an address it isn't set up to use.",
      request_expired: "This sign-in took too long, or was already finished.",
      unavailable: "Something went wrong on our side.",
    },
    unknown: "Something went wrong with this sign-in.",
    help: "Go back to the app and try again. If it keeps happening, tell whoever runs the app.",
    accountLink: "Go to your account",
  },

  invite: {
    loading: "Opening your link…",
    incomplete: "This link is incomplete. Copy the whole link you were sent, or ask for a new one.",
    invalidTitle: "This link can't be used",
    invalidHelp: "Ask whoever sent it for a new one.",
    restarted: "That took a while, so we started again. Try once more.",
    welcome: (name: string) => `Welcome, ${name}`,
    enrollLead: (username: string) => `Set up how you'll sign in as ${username}.`,
    recoverTitle: "Recover your account",
    recoverLead: (username: string) => `Set up a new way to sign in as ${username}. Your other sessions will be signed out.`,
    passkeyPitch: "A passkey is the safest choice: your device's screen lock or a security key signs you in, and there is no password to steal.",
    createPasskey: "Create a passkey",
    useAppInstead: "Use a password and authenticator app instead",
    noPasskeySupport: "This browser can't create passkeys, so set up a password and an authenticator app.",
    doneTitle: "You're all set",
    doneLead: "Your passkey is ready. Next time, choose “Sign in with a passkey”.",
    postQuantum: "This passkey uses post-quantum signatures (ML-DSA).",
  },

  appSetup: {
    title: "Password and authenticator app",
    lead: "You'll need both each time you sign in.",
    password: "Choose a password",
    passwordHint: "At least 12 characters. A few unrelated words works well.",
    confirm: "Type it again",
    mismatch: "The passwords don't match.",
    addTitle: "Add Katra to your authenticator app",
    scanHelp: "Scan this code with an app such as 1Password, Bitwarden, Google Authenticator or Microsoft Authenticator.",
    qrAlt: "QR code for your authenticator app",
    cantScan: "Can't scan it? Enter this key instead",
    setupKey: "Setup key",
    code: "Code from the app",
    codePlaceholder: "123456",
    finish: "Finish setting up",
  },

  // The console's My account.
  account: {
    title: "My account",
    loading: "Loading your account…",
    loadFailed: "Your account couldn't be loaded. Try again in a moment.",
    profile: "Profile",
    displayName: "Display name",
    username: "Username",
    email: "Email",
    noEmail: "None",
    profileHelp: "Ask an administrator if any of these need changing.",
    passkeys: "Passkeys",
    noPasskeys: "No passkeys yet. A passkey is the safest way to sign in.",
    passkey: "Passkey",
    passkeyDetails: (algorithm: string, added: string, used: string) => `${algorithm} · added ${added} · used ${used}`,
    postQuantum: "Post-quantum",
    remove: "Remove",
    removeLabel: (nickname: string) => (nickname ? `Remove ${nickname}` : "Remove passkey"),
    removed: "Passkey removed.",
    lastMethod: "This is your only way to sign in. Add another passkey first.",
    addPasskey: "Add a passkey",
    added: "Passkey added.",
    addedPostQuantum: "Passkey added. It uses post-quantum signatures.",
    notVerified: "Your device's response couldn't be verified. Try again.",
    passwordTitle: "Password and authenticator app",
    appSetUp: "Set up.",
    appMissing: "Your authenticator app is missing: ask an administrator for a recovery link.",
    recoveryCodesLeft: (n: number) => `${n} of 10 recovery codes left.`,
    noRecoveryCodes: "You have no recovery codes.",
    newRecoveryCodes: "Make new recovery codes",
    confirmNewCodes: "Your current recovery codes stop working as soon as new ones are made.",
    makeCodes: "Make new codes",
    cancel: "Cancel",
    sessions: "Where you're signed in",
    thisBrowser: "This browser",
    active: (when: string) => `Active ${when}`,
    signOutLabel: (device: string) => `Sign out ${device}`,
    signOut: "Sign out",
    sessionEnded: "Signed out that session.",
    othersEnded: (n: number) => (n === 1 ? "Signed out 1 other session." : `Signed out ${n} other sessions.`),
    signOutOthers: "Sign out everywhere else",
    apps: "Connected apps",
    noApps: "No apps are connected.",
    appDetails: (when: string) => `Connected ${when}`,
    offline: "Stays signed in",
    disconnect: "Disconnect",
    disconnectLabel: (app: string) => `Disconnect ${app}`,
    disconnected: (app: string) => `Disconnected ${app}.`,
  },

  logout: {
    loading: "Loading…",
    title: "Sign out of Katra?",
    leadFor: (app: string) => `${app} asked to sign you out of Katra.`,
    lead: "You'll be signed out of Katra in this browser.",
    effect: "Apps you signed in to through Katra in this browser will ask you to sign in again.",
    signOut: "Sign out",
    cancel: "Cancel",
    doneTitle: "You're signed out",
    doneLead: "You've signed out of Katra in this browser.",
    signInAgain: "Sign in again",
    errorTitle: "This sign-out can't continue",
    reasons: {
      invalid_request: "The app sent a sign-out request Katra couldn't read.",
      unknown_application: "The app you came from isn't set up to use Katra, or has been turned off.",
      invalid_post_logout_redirect_uri: "The app you came from asked to return to an address it isn't set up to use.",
      request_expired: "This sign-out took too long, or was already finished.",
      unavailable: "Something went wrong on our side.",
    },
    unknown: "Something went wrong with this sign-out.",
    errorHelp: "Nothing was signed out. You can sign out from your account page.",
    accountLink: "Go to your account",
  },

  console: {
    name: "Katra console",
    pageTitle: (page: string) => `${page} · Katra console`,
    skipToContent: "Skip to content",
    navLabel: "Console",
    homeLink: "Katra console home",
    nav: {
      apps: "Apps",
      account: "My account",
      admin: "Admin",
    },
    signedInAs: (name: string) => `Signed in as ${name}`,
    signOut: "Sign out",
    loading: "Loading…",
    signingIn: "Signing you in…",
    roles: {
      owner: "Owner",
      admin: "Administrator",
      "user-manager": "People manager",
      "app-manager": "Applications manager",
      auditor: "Auditor",
    },
    apps: {
      title: "Apps",
      greeting: (name: string) => `Hello, ${name}`,
      lead: "Here's everything you can open through Katra.",
      searchLabel: "Search apps",
      searchHint: "Press / to search",
      results: (n: number) => (n === 1 ? "1 app" : `${n} apps`),
      uncategorized: "Other",
      notThroughKatra: "Doesn't sign in through Katra",
      noneYet: "There's nothing here for you yet. When you're given access to an app, it will appear here.",
      noMatch: (query: string) => `Nothing matches “${query}”.`,
      loadFailed: "Your apps couldn't be loaded. Check your connection and try again.",
      retry: "Try again",
    },
    admin: {
      title: "Admin",
      roles: (roles: string[]) => `Your roles: ${new Intl.ListFormat("en", { type: "conjunction" }).format(roles)}.`,
      coming: "Coming soon: people, groups, invitations, applications, access policies, protected resources, service accounts, the audit log and settings.",
      noRole: "Administration needs a role, and you don't have one. Ask an owner if you need one.",
    },
    notFound: {
      title: "Page not found",
      body: "There's nothing here.",
      homeLink: "Go to the console's home page",
    },
    signInFailed: {
      title: "Signing in didn't work",
      body: "The sign-in couldn't be completed. It may have taken too long, or been started in another tab.",
      tryAgain: "Sign in again",
    },
    failed: {
      title: "Something went wrong",
      body: "The console couldn't load this page. Check your connection and try again.",
      reload: "Try again",
    },
  },
};

export type Messages = typeof en;

/** The strings for the person's language. English is the only one so far. */
export const m: Messages = en;
