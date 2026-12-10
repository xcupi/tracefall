package browserdb

import "testing"

func TestRecognize_TorBrowserAndThunderbirdProfiles(t *testing.T) {
	cases := []struct {
		name     string
		relPath  string
		isSQLite bool
		wantKind Kind
		wantProf bool
	}{
		{
			name:     "portable tor browser space places",
			relPath:  `Users\alice\Desktop\Tor Browser\Browser\TorBrowser\Data\Browser\profile.default\places.sqlite`,
			isSQLite: true,
			wantKind: KindOther,
			wantProf: true,
		},
		{
			name:     "portable torbrowser compact places",
			relPath:  `TorBrowser/Data/Browser/profile.default/places.sqlite`,
			isSQLite: true,
			wantKind: KindOther,
			wantProf: true,
		},
		{
			name:     "portable torbrowser cookies",
			relPath:  `Users/alice/Downloads/TorBrowser/Data/Browser/profile.default/cookies.sqlite`,
			isSQLite: true,
			wantKind: KindCookies,
			wantProf: true,
		},
		{
			name:     "portable tor-browser cookies",
			relPath:  `opt/tor-browser/Browser/TorBrowser/Data/Browser/profile.default/cookies.sqlite`,
			isSQLite: true,
			wantKind: KindCookies,
			wantProf: true,
		},
		{
			name:     "thunderbird windows calendar sqlite",
			relPath:  `Users\alice\AppData\Roaming\Thunderbird\Profiles\abc123.default-release\calendar-data\local.sqlite`,
			isSQLite: true,
			wantKind: KindOther,
			wantProf: true,
		},
		{
			name:     "thunderbird linux dotdir calendar sqlite",
			relPath:  `home/alice/.thunderbird/abc123.default-release/calendar-data/local.sqlite`,
			isSQLite: true,
			wantKind: KindOther,
			wantProf: true,
		},
		{
			name:     "non sqlite rejected",
			relPath:  `TorBrowser/Data/Browser/profile.default/cookies.sqlite`,
			isSQLite: false,
			wantKind: KindNone,
			wantProf: true,
		},
		{
			name:     "unrelated app sqlite rejected",
			relPath:  `Users/alice/Documents/notes/local.sqlite`,
			isSQLite: true,
			wantKind: KindNone,
			wantProf: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := InBrowserProfile(tc.relPath); got != tc.wantProf {
				t.Errorf("InBrowserProfile(%q) = %v, want %v", tc.relPath, got, tc.wantProf)
			}
			if got := Recognize(tc.relPath, tc.isSQLite); got != tc.wantKind {
				t.Errorf("Recognize(%q, %v) = %q, want %q", tc.relPath, tc.isSQLite, got, tc.wantKind)
			}
		})
	}
}
