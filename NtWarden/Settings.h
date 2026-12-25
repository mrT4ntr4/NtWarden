#pragma once

#include "ProcessColor.h"


struct Settings {
	Settings();
	bool ShowPet{false};
	bool ExtraViewports{false};

	enum ProcessColorIndex {
		NewObjects,
		DeletedObjects,
		Manageed,
		Immersive,
		Services,
		Protected,
		Secure,
		InJob,
	};

	std::vector<ProcessColor> ProcessColors;
};

