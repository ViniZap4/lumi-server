package federation

// unpublishRestricted takes down what the mirror holds under a restricted
// folder, after the book's rules may have changed. Most notes that come under
// a new rule get a new id, and the delete of the old one takes them down; a
// canvas and a note with an opaque id keep theirs.
func (s *Session) unpublishRestricted() {
	rules := s.links.rules(s.vaultID)
	if len(rules) == 0 {
		return
	}
	notes, err := s.notesUnder(rules)
	if err != nil {
		s.deps.Log.Warn().Err(err).Str("peer", s.peerURL).Str("vault", s.vaultID.String()).
			Msg("federation: published notes under a rule not listed; closing link")
		s.close() // it redials, and the opening lists only what is in scope
		return
	}
	for _, n := range notes {
		if s.isPublished(n.ID) {
			s.publishSync(n.ID, false)
		}
	}
}
